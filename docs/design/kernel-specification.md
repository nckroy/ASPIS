<!-- SPDX-FileCopyrightText: 2026 Nicole Roy -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# The kernel specification

*2026-11-25, updated 2026-11-29. The kernel specification: the mechanism behind the M2 kernel records, and every mechanism question still open. It follows ADRs 0047 to 0061, and records what C10, C11, C12, C13a, C13b and C14 settled.*

This note is the kernel specification that [0047](../decisions/0047-the-kernel-follows-sel4.md), rule 5 names. The records say what is decided, what is guaranteed, and why. This note says how the kernel does it: each object's operations and their arguments, the order of steps inside the kernel, and the queue and allocation strategies.

- **seL4 fills the gaps.** Where this note says nothing, the kernel does what the reference manual of seL4 17.0.0 with MCS says ([0047](../decisions/0047-the-kernel-follows-sel4.md), rule 1). ASPIS follows seL4's design, not its code, and copies no seL4 source.
- **The records win.** Every mechanism here must keep the guarantees of the records, listed in [Invariants the prototype checks](#invariants-the-prototype-checks). If a section here and a record disagree, the record is right and the section is wrong.
- **It changes with the prototype.** The mechanism is settled alongside a prototype of chunks C10 to C16, or of C17 for the kernel interface library and C70 for debugging. This note may change with the prototype without an edit to the records, as long as every guarantee still holds. A change that would break one is an edit to the record that gives the guarantee, proposed in the pull request that needs it ([0047](../decisions/0047-the-kernel-follows-sel4.md), rule 5).
- **Open questions are numbered.** Each is listed once, as K01, K02, …, under [Open questions](#open-questions) at the end, and the sections link to them. The [design backlog](design-backlog.md#m2-kernel-objects) carries them as D150 to D160, grouped, under M2. D161, under [M3](design-backlog.md#m3-node-user-space-and-the-entropy-gate), carries K12, and D162, under [M6](design-backlog.md#m6-a-console-you-can-log-in-to), carries K73. K10 and K61 belong to D95 and D115.
- **The records are accepted.** The project owner accepted ADRs 0047 to 0061 on 2026-11-25, with the call-language records 0062 to 0068 that this note cites for message layouts ([call-language specification](call-language.md)).

The sections follow the order in which the kernel is built: memory and address spaces, capabilities, threads and scheduling, SMP, IPC, eventcounts, interrupts, memory objects and paging, faults, jobs and memory reclaim, the kernel interface library, processes and spawn, debugging, the boot hand-off, and the model-checking properties of the kernel's concurrent protocols.

## The model

### How far the kernel follows seL4

The kernel follows seL4 17.0.0 with MCS enabled ([0047](../decisions/0047-the-kernel-follows-sel4.md), rule 1).

It adopts these seL4 mechanisms unchanged, except where a later section says otherwise ([0047](../decisions/0047-the-kernel-follows-sel4.md), rule 2):

- untyped memory and retype;
- thread control blocks, with `TPIDR_EL0` saved and restored as seL4 saves its TLS base;
- CNodes, rights, badges and the capability derivation tree;
- MCS scheduling contexts, passive servers and donation;
- SMP under one kernel lock;
- synchronous endpoints with call and reply, the per-thread IPC buffer and 120 message words;
- interrupt handler capabilities;
- a fault endpoint and a timeout endpoint per thread.

The departures of [0047](../decisions/0047-the-kernel-follows-sel4.md), rule 3 change seL4's mechanism as follows.

- **Eventcounts replace notifications.** The kernel has no notification object. Where seL4 binds a notification to a thread, ASPIS binds an eventcount ([0053](../decisions/0053-eventcounts.md), rule 5). Where seL4 delivers an interrupt to a notification, ASPIS advances an eventcount ([0055](../decisions/0055-interrupt-objects.md), rule 2).
- **Memory objects are kernel objects.** seL4 sends every page fault to the faulting thread's fault endpoint, and leaves paging to user space. In ASPIS, a fault on a missing page of a mapped memory object goes to the object's pager as a page request ([0057](../decisions/0057-memory-objects-and-the-pager-protocol.md), rule 6). Faults that aren't about a missing page, such as an access with no mapping or without the needed right, still go to the thread's fault endpoint ([0056](../decisions/0056-faults-and-page-fetch-deadlines.md), rule 1).
  - To do this, the kernel keeps records that no capability names: a record for each mapping, linked to its memory object so that a page can be unmapped everywhere; each object's page tracking (its page index, pending marks and dirty state); and a share count for each frame that copy-on-write clones share.
  - seL4 makes no object that lacks a capability. These records are made from the memory of the job responsible: the address space's job for page tables and mapping records, and the memory object's job for its page tracking ([0048](../decisions/0048-kernel-memory-and-address-spaces.md); [0058](../decisions/0058-jobs-and-budgets.md)). How they are allocated inside that memory is open ([K02](#k02-small-kernel-records)).
- **Jobs are kernel objects.** seL4 has none. Each piece of untyped memory belongs to a job, and an object belongs to the job whose untyped memory it is made from. The job's capability gives the job memory, makes child jobs, lists, stops, resumes and ends the job's threads, and sets its limits. A process holds untyped memory of its job, not the job's capability, which stays with the job's manager ([0058](../decisions/0058-jobs-and-budgets.md), rule 9; [Job capabilities](#job-capabilities)).
- **Every blocking operation takes a deadline and can be canceled.** seL4's endpoint operations take no timeout, and MCS reports only budget exhaustion as a timeout fault. ASPIS adds an optional deadline argument to every blocking call, and a cancel operation on the thread's capability ([0054](../decisions/0054-ipc-endpoints.md), rules 5 and 6; [0053](../decisions/0053-eventcounts.md), rule 7; [0051](../decisions/0051-scheduling-timers-and-deadlines.md), rule 5).
- **Canceling a call takes the caller's scheduling context back.** In seL4 17.0.0, `cancelIPC` in `src/object/endpoint.c` calls `reply_remove_tcb` for a caller blocked on a reply, and the donated scheduling context stays with the server. In ASPIS the kernel invalidates the reply object, returns the context to the caller from wherever it has been donated along a chain of calls, and sends each passive server left without a context a context-withdrawn fault on its timeout endpoint. Unbinding a donated context, and destroying a server or a reply object in the chain, take it back the same way. The steps are in [Passive servers and taking a context back](#passive-servers-and-taking-a-context-back).
- **Only the holder answers a donated call** (C12). seL4 17.0.0 lets any thread with the reply capability reply, and `reply_remove` takes a reply out of the middle of a context's call stack, leaving the context where it is. In ASPIS a donated call is answered only by the thread that holds its context, at the top of the context's stack; any other replier gets "not the holder", and nothing changes. So a reply always returns the context to the caller it came from, and a take-back's walk always finds each context's stack whole ([Passive servers and taking a context back](#passive-servers-and-taking-a-context-back)). C14's reply operation inherits the rule.
- **A system call's budget check reads the count at the trap** (C12). seL4 17.0.0's `c_handle_syscall` takes the kernel lock first, and only then does `handleSyscall` read the time and call `checkBudgetRestart`, so the check sees the budget less the call's wait for the lock. ASPIS's entry reads the count before it waits, checks the budget at that count, and still charges the wait to the thread. Checked after the wait, a thread whose waits outlast its budget never makes a call. Each time its budget runs out, a thread holds its core for at most one entry past the end, and the time past it is an overrun ([0051](../decisions/0051-scheduling-timers-and-deadlines.md), rule 1; [Scheduling contexts and budgets](#scheduling-contexts-and-budgets)).
- **Suspending a thread doesn't cancel its wait.** seL4's `suspend` cancels the thread's IPC. ASPIS leaves the wait in place ([0061](../decisions/0061-debugging.md), rule 3; [Suspending a thread](#suspending-a-thread)).
- **Up to three capabilities transfer in a message.** seL4's receiver names one receive slot in its IPC buffer, by a CNode, an index and a depth, and `transferCaps` in `src/kernel/thread.c` moves at most one capability into it. In ASPIS the receiver names up to three receive slots, and up to three capabilities move, each into its own slot, as a child of the sender's capability. The rest of transfer follows seL4, unwrapping included ([0054](../decisions/0054-ipc-endpoints.md), rule 7; [Capability transfer](#capability-transfer)).
- **Every copy is a child of the capability it came from.** seL4's mapping database marks a new capability revocable only when it is untyped memory, a newly badged endpoint copy or made by retype (`isCapRevocable`), and a plain copy becomes its source's sibling, so revoking a plain copy deletes nothing. ASPIS records each slot's depth in the tree instead, and inserts every copy, badged copy, transfer, binding and retype one level below the capability it came from, as [0049](../decisions/0049-capability-spaces-rights-and-revocation.md), rule 4 requires. When a capability that has children is deleted, its children stay under its parent, behind a barrier that keeps them out of any sibling's run. So revoking any capability reaches exactly what was derived from it, and the revocable and first-badged marks are gone ([Derivation and revocation](#derivation-and-revocation)).
- **Deleting an object finishes the objects that only it reached.** seL4's `reduceZombie` (in `src/object/cnode.c`) moves the zombie of a nested object, such as a CNode whose last capability was in the CNode being deleted, into that object's own first slot, and leaves it there with its slots uncleared until a revocation of its untyped memory reaches it. [0049](../decisions/0049-capability-spaces-rights-and-revocation.md), rule 4 says that when the last capability to an object is deleted, the object is destroyed, so ASPIS clears the nested object in the same deletion: waiting zombies are kept on a stack threaded through park slots, with bounded work per step and no recursion ([Derivation and revocation](#derivation-and-revocation)). Only objects that no lookup can name still wait for their untyped memory's revocation, as in seL4: objects that hold each other's last capabilities, and what a thread's deletion of its own root hadn't reached when a preemption point stopped it after the thread was stopped ([The kernel lock and long operations](#the-kernel-lock-and-long-operations)).
- **A thread's scheduling context is bound by a copy** (C12). seL4 17.0.0 binds a context to its thread by pointer (`tcbSchedContext`), so revoking a capability to the context doesn't unbind it. In ASPIS the thread keeps a copy of the context's capability in its slot 5, as a child of the one presented, as it keeps its fault and timeout endpoints, since every lasting reference from a presented capability holds a copy ([0049](../decisions/0049-capability-spaces-rights-and-revocation.md), rule 4). So revoking the capability presented unbinds the context ([Kernel bindings that hold capabilities](#kernel-bindings-that-hold-capabilities)).
- **Fault replies carry no register values.** seL4's fault replies may set some of the faulting thread's registers. In ASPIS the reply only resumes the thread, and the kernel reads none of its contents. A handler that changes registers does so through the thread's capability before it replies ([0061](../decisions/0061-debugging.md), rule 3; [0064](../decisions/0064-the-call-header-and-wire-encoding.md), rule 9; [Fault delivery](#fault-delivery)).
- **A capability's kind and rights can be read.** seL4 reports a capability's type only through a call in debug builds. ASPIS adds identify, which any build offers ([Capability spaces and lookup](#capability-spaces-and-lookup); [0066](../decisions/0066-capability-parameters-and-server-streams.md), rules 1 and 4).
- **Message lengths are in octets.** seL4's message info gives a message's length in words. ASPIS's gives octets, from 0 to 960, so every message has an exact end ([0054](../decisions/0054-ipc-endpoints.md), rule 3; [0064](../decisions/0064-the-call-header-and-wire-encoding.md), rule 2; [Endpoint operations and messages](#endpoint-operations-and-messages)). seL4 clamps a length out of range; ASPIS refuses the send with "invalid argument", since a clamped octet length would lose the message's exact end (C14; [K28](#k28-message-and-buffer-layout)).
- **Destroying an endpoint or an eventcount releases its waiters one at a time** (C14). seL4's `cancelAllIPC` releases every thread queued on an endpoint in one operation, with no preemption point inside it. In ASPIS the last capability to an endpoint or an eventcount with waiters becomes a zombie, and each step of the deletion releases one waiter, so the work under the kernel lock stays bounded ([0052](../decisions/0052-smp-bring-up-and-the-kernel-lock.md), rule 2; [Derivation and revocation](#derivation-and-revocation)). The released waiters also see something else: seL4 sets each to restart, so it makes its system call again and finds its capability gone, while ASPIS ends each queued send, call and receive "object destroyed", not delivered, so the runtime can report the call as unreachable, and so it ends each eventcount waiter whose target the count hasn't reached ([K30](#k30-results-and-error-names)). An eventcount waiter whose target the count has reached gets the count, as a wake does. A queued fault never meets the release: the faulting thread's copy of the endpoint, in its slot 3 or 4, is itself a capability to it, and that copy's unbind step withdraws the fault first, with [K50](#k50-a-fault-in-flight-when-its-endpoint-is-unset)'s outcome.
- **A call needs grant or grant-reply, and a receive names a free reply object** (C14). seL4 MCS lets a call through on a capability with neither right, and leaves the caller inactive, with no reply to wait for; and a receive may name no reply object. ASPIS refuses both with "missing right" and "invalid capability", so every call has a reply object to answer it, cancel it, or end it when the object is destroyed ([IPC deadlines and cancellation](#ipc-deadlines-and-cancellation)). When a receive names a reply object that a call is still waiting on, or that another thread is receiving with, seL4 17.0.0 MCS's `receiveIPC` cancels that thread's IPC and goes on receiving. ASPIS refuses the receive, and a reply and receive before it replies, with "busy", and changes nothing, so a call is never ended silently by its server's next receive.
- **Canceling badged sends needs a badge** (C14). seL4 17.0.0's `invokeCNodeCancelBadgedSends` succeeds and does nothing for an unbadged endpoint capability. ASPIS invokes the operation on the endpoint capability itself, and refuses an unbadged one with "invalid argument", since badge 0 marks the unbadged senders, and a manager that cancels on it has named the wrong capability ([Sessions and badges](#sessions-and-badges)).
- **The kernel manages MSIs, and a revocation keeps the ITS's shared tables** (C13b). seL4 17.0.0 has no MSI support on Arm, and its `cteRevoke` deletes every descendant. ASPIS's kernel programs GICv2m and the ITS ([0055](../decisions/0055-interrupt-objects.md), rule 4). It keeps the capabilities of the ITS's command queue and device and collection tables in a kernel page that no lookup reaches, and a revocation that reaches them deletes every other descendant and reports how many it kept ([K40](#k40-a-revocation-that-meets-an-its-table)).
- **A passive receiver doesn't hear its bound eventcount** (C14). seL4 MCS wakes a passive server through its bound notification on the notification's scheduling context. An eventcount has no context, so waking a receiver that holds none would leave it ready with nothing to run on. A receive by a thread that holds no context neither waits on its bound eventcount nor reports its advances; the advance is reported at its first receive made while it holds one ([Threads bound to an eventcount](#threads-bound-to-an-eventcount)).
- **System calls come only from the kernel interface library.** seL4 accepts a system call from any address. ASPIS accepts one only from the library's code mapping ([The kernel interface library](#the-kernel-interface-library)).
- **The log ring and the boot framebuffer are kernel objects** ([0042](../decisions/0042-log-ring-and-panic-path.md), rules 5 and 6). seL4 has neither.

### Invariants the prototype checks

[0047](../decisions/0047-the-kernel-follows-sel4.md), rule 6 lists the guarantees that every mechanism in this note must keep. The prototype of C10 to C16 checks each one with tests.

| Invariant | Decided in | What the prototype shows |
|---|---|---|
| The kernel never waits for anything outside itself | [0047](../decisions/0047-the-kernel-follows-sel4.md), rule 4 | A pager, server or memory server that never answers delays only the threads waiting on it. Other threads' system calls on every core complete, and no kernel lock is held while a thread waits |
| The kernel never dereferences a user address, and never takes a page fault in kernel mode | [0048](../decisions/0048-kernel-memory-and-address-spaces.md), rule 5 | Every system call that names user memory reaches it through the direct map after a software walk, and fails with "not resident" rather than fault. The kernel treats a synchronous abort taken at EL1 as a panic, and tests run with PAN on where the CPU has it |
| After boot, the kernel never allocates memory that no job supplied | [0047](../decisions/0047-the-kernel-follows-sel4.md), rule 2; [0048](../decisions/0048-kernel-memory-and-address-spaces.md), rule 1 | The kernel has no heap. Each object, page table and kernel record is charged to a job, and a job's accounting returns to zero when the job ends |
| No mapping is both writable and executable | [0048](../decisions/0048-kernel-memory-and-address-spaces.md), rule 6 | A request for a writable and executable mapping is refused, and a walk of every page table, kernel and user, finds no entry that is both |
| Every blocking call takes a deadline and can be canceled | [0047](../decisions/0047-the-kernel-follows-sel4.md), rule 3 | Every blocking operation in the kernel's interfaces has a deadline argument. A test blocks a thread in each one, then cancels it, and lets another's deadline pass |
| Reservations are never taken away; memory is reclaimed before it is refused; there is no out-of-memory killer | [0058](../decisions/0058-jobs-and-budgets.md), rules 3, 6 and 7 | Under memory pressure, a job within its reservation keeps working, and a job that can't borrow gets a typed memory fault, never a kill |
| A writer never spends another job's memory; a reader can't make another job's faults fail while that job has clean pages to evict | [0057](../decisions/0057-memory-objects-and-the-pager-protocol.md), rule 4; [0058](../decisions/0058-jobs-and-budgets.md), rule 6 | A write to a shared copy-on-write page is charged to the writer's object's job only. A reader that touches many pages of a cache job causes evictions in that job, not failed faults, both when the job is at its limit and when it is below its limit on a node whose pool is used up |
| Raw capabilities never leave a node | [0002](../decisions/0002-capability-security-model.md), rule 5 | The kernel has no network code. This is checked in the network server, not in the kernel |

## Memory and address spaces

### Boot memory

This section gives the mechanism behind [0048](../decisions/0048-kernel-memory-and-address-spaces.md), rules 1 and 2.

At boot the kernel reads the boot information's memory map ([0041](../decisions/0041-boot-abi.md), rule 3) and keeps these ranges for itself:

- its image, which the memory map types as kernel image, except the pages of the kernel interface library that the image carries;
- the panic symbol table, which the stub places right after the kernel image, inside the same range ([The panic symbol table](#the-panic-symbol-table));
- one stack per core;
- its own page tables for the upper half;
- the log ring ([0042](../decisions/0042-log-ring-and-panic-path.md), rule 1);
- the interrupt table: an entry of 128 bytes for every SPI and for every LPI the kernel will use, after its header pages, which hold the slots of the ITS's shared tables, the LPI bitmap and the bitmap of mapped ITS devices ([Interrupt handlers](#interrupt-handlers); C13b);
- on a GICv3 whose ITS the kernel uses, the redistributors' LPI property table, 8 KiB for 8192 LPIs, and each core's pending table, one page aligned to 64 KiB, of which its redistributor reads 2 KiB ([MSI and the GICv3 ITS](#msi-and-the-gicv3-its); C13b);
- the memory for its boot objects, which [What the root server receives](#what-the-root-server-receives) lists.

Everything else in usable RAM goes to the root server as untyped memory, in the root job. Boot objects belong to no job, count against no reservation or limit, and are never destroyed. Page tables and mapping records made later for the root server's address space come from the root job ([0048](../decisions/0048-kernel-memory-and-address-spaces.md), rule 1).

**How the kernel divides the memory map (C10).**

- **Rounding.** Usable ranges are rounded inward to whole pages, and every other type outward.
- **Precedence.** Where ranges overlap, the more restrictive type wins, in this order:
  1. firmware-reserved, ACPI reclaimable, ACPI non-volatile, unusable, and any type the kernel doesn't know;
  2. the seed;
  3. the framebuffer;
  4. the kernel image, the initial image and the boot information;
  5. MMIO;
  6. usable.
- **Kept ranges are kept whole.** The kernel image, initial image and boot information ranges are kept with their slack pages. So the panic symbol table, inside the kernel image's range, is kept with the image. The stub's alignment slack, up to 2 MiB, is kept too.
- **ACPI memory is left alone.** ACPI reclaimable memory is neither in the direct map nor untyped memory. Whether it is given out once the tables are read is C65's choice.
- **RAM beyond the direct map's reach** isn't used. That is usable RAM at or above 2^47 ([Address-space layout](#address-space-layout)). The boot log says how much there was.
- **The boot allocator** is the kernel's only page source before untyped memory exists.
  - It hands out single pages of usable RAM, top-down from the highest usable range, each from a range's end, so a page never splits a free range. The kernel zeroes each page it takes.
  - It also hands out runs of pages with an alignment (C13b): the highest aligned run. Such a run can leave free pages above it, splitting a range. A 64 KiB-aligned pending table does unless its range ends just 4 KiB past a 64 KiB boundary, so each core's table can leave a free fragment of under 64 KiB, which becomes untyped memory. A memory map may fill the free set's 256 ranges, so a run whose taking would split a range past that bound is passed over for the run at a range's base, when that base is aligned, which splits nothing. Only when no run fits does the boot stop, naming the full set.
  - Before the switch to the kernel's own tables, the kernel reaches each page it takes through the boot window ([Address-space layout](#address-space-layout), "Bootstrap tables and the switch"), so the allocator may take any usable page.
  - It serves the kernel's own page tables, the boot CNodes, C12's three scheduler pages (the scheduling-control CNode, the first thread and its context; [What the root server receives](#what-the-root-server-receives)), each core's slot in the per-core window, and the four tables of the identity map the other cores start through (C12; [Starting secondary cores](#starting-secondary-cores)), the interrupt table and the LPI tables (C13b), which take runs of pages with an alignment, and later chunks' boot objects. The kernel counts the cores the device tree names before the seal, at most 8, and maps a slot for each.
  - Once the boot objects are made, the kernel seals it. A request after that is a kernel bug, and panics ([0048](../decisions/0048-kernel-memory-and-address-spaces.md), rule 1).
- **Untyped memory** is the usable RAM below 2^47 that the boot allocator never handed out. The kernel splits it into naturally aligned power-of-two pieces, from 4 KiB to 2^47 bytes, the largest that fit first, and zeroes it once ([Untyped memory and kernel records](#untyped-memory-and-kernel-records)).
- **Device untyped memory** follows seL4: everything up to the processor's physical address size that no memory-map range other than MMIO covers.
  - The size comes from `ID_AA64MMFR0_EL1.PARange`, at most 48 bits. Every range is rounded outward here, so a page that holds any RAM is never device memory.
  - It leaves out the devices the kernel drives ([0048](../decisions/0048-kernel-memory-and-address-spaces.md), rule 1): the PL011's `reg`, and every `reg` of the interrupt controller's node (`arm,cortex-a15-gic`, `arm,gic-400` or `arm,gic-v3`) and of its children (`arm,gic-v2m-frame`, `arm,gic-v3-its`).
  - The kernel doesn't translate addresses through a bus's `ranges` yet. So it reads a `reg` as a physical address only where that is certain: the UART's node and the interrupt controller's node must be children of `/`, and the interrupt controller's children need its `ranges` to be empty, as QEMU `virt`'s is.
  - The kernel stops at boot, rather than give a frame of its own devices away, when it can't name them for certain: with no device tree, with no interrupt controller it knows, with one of these nodes elsewhere in the tree, or with a `reg` it can't read. C65 reads the same devices from ACPI's MADT and SPCR. The Pi 4's devices sit under `/soc`, whose `ranges` translate them, so booting it (MH) needs the translation first.
  - It is never zeroed, and never in the direct map.
- **The boot capability space** holds up to 2048 pieces, RAM and device together, as untyped capabilities ([What the root server receives](#what-the-root-server-receives)). A piece beyond that panics in a test build. In production it goes unused, with a warning in the boot log.
- **Each core's entry stack and scheduler data** are in its slot of the per-core window ([Address-space layout](#address-space-layout)): 64 KiB of stack above an unmapped guard page, the data at the stack's top, which `TPIDR_EL1` holds, then the core's start record, and a 16 KiB emergency stack above a guard page of its own. An overflow of an entry stack takes a translation fault on its guard page, which is taken on the same stack, so the kernel's synchronous and SError vectors check the stack pointer before they store a frame. One within 64 KiB below the entry stack, or less than a frame above its base, is an overflow: the vector switches to the emergency stack and panics, naming the core, having written nothing below the guard, where the slot below holds another core's data (C12).
- **The boot core's stack and the log ring** are in the kernel image's `.bss`. The stack has a page-aligned section of its own, with an unmapped guard page below it, so an overflow takes a translation fault, which panics and names the overflow, rather than corrupting `.bss`. The exception entry's own frames then land below the guard page, in the bootstrap tables, which nothing uses after the switch. The empty table that `TTBR0_EL1` holds when no user address space is active is live, so it isn't among them: it is read-only data in the image, which the kernel's tables map read-only.

### Untyped memory and kernel records

This section gives the mechanism behind [0048](../decisions/0048-kernel-memory-and-address-spaces.md), rule 1, and [0058](../decisions/0058-jobs-and-budgets.md), rules 1, 3 and 4.

- **Retype.** Every object made after boot is made by retyping untyped memory, as in seL4. The object belongs to the job of the piece it came from. No call that makes an object names a job, and none needs a job's capability, except making a child job ([Job capabilities](#job-capabilities)).
- **Where objects go in a piece.** As in seL4, a piece has a watermark: below it, memory has been retyped; above it, memory is free. A retype aligns the watermark up to the object's size, then places the objects one after another. Device untyped memory makes only frames and smaller device untyped pieces, so the kernel never keeps its own records in MMIO.
- **Retype through capabilities (C11).** Retype takes an untyped capability, an object type with its size, and a run of empty slots in one CNode, as seL4's `Untyped_Retype` does. It makes at most 256 objects, seL4's default fan-out limit, and inserts each new capability as a child of the untyped capability. The watermark lives in the untyped capability, as in seL4. Copying an untyped capability marks the source full, as seL4's `setUntypedCapAsFull` does, so two capabilities to one piece never hand out the same memory, and an untyped capability with children can't be copied. Page tables get no capability ([Address-space layout](#address-space-layout)).
- **Pieces.** A job holds its memory as pieces of untyped memory. Reserved memory is carved from the parent's reservation. Borrowed memory is lent from the pool in page-sized pieces, or in larger pieces for large objects, so that a piece the job empties can be returned whole. Which objects come from which size is open ([K04](#k04-piece-sizes)).
- **The index of a job's pieces.** The kernel keeps, for each job, an index of the pieces it holds, so that it can find free memory on a fault, when no caller names any. Where the index's own memory comes from is open ([K03](#k03-the-index-of-a-jobs-pieces)).
- **Small records.** A fault can need records that have no capability of their own: mapping records, nodes of an object's page index, pending marks and per-frame share counts. They come from the job responsible ([0057](../decisions/0057-memory-objects-and-the-pager-protocol.md), rule 2). seL4's untyped memory is a watermark allocator, so small records freed inside a piece can't be reused until the piece is empty. How the kernel keeps them is open ([K02](#k02-small-kernel-records)).
- **Which piece a fault uses.** Whether the kernel takes a fault's memory from reserved pieces before borrowed ones is open ([K05](#k05-which-pieces-a-fault-uses-first)).
- **Untyped capabilities a process holds.** A job's manager gives the job memory through the job's capability, and may pass untyped capabilities for those pieces to the job's processes, which make objects from them. How that relates to the pieces the kernel uses for faults is open ([K06](#k06-untyped-capabilities-and-fault-memory)).
- **Taking a piece back.** The memory server takes an empty piece back in one kernel operation. Under the kernel lock, the kernel checks that nothing has been made from the piece, and removes it from the job and its index in the same step. It fails if anything has been made from it. So taking back can't race with a retype or a fault.
- **Clearing.** Free untyped memory is always zero, so a retype never needs to clear.
  - The kernel zeroes RAM untyped memory once at boot.
  - A reset clears the used part from the top down, in 64 KiB chunks, and records its progress in the watermark, as seL4's `resetUntypedCap` does. So a reset is a long operation that resumes where it stopped ([The kernel lock and long operations](#the-kernel-lock-and-long-operations)).
  - As in seL4, a piece is reset only when nothing derives from its capability, which the derivation tree shows: a retype through an untyped capability with no children resets the piece first, then makes objects from its start. The kernel writes the lowered watermark back into the capability after each chunk, so a preempted retype resumes the reset where it stopped. A retype through a capability that has children makes objects from the watermark.
  - Device untyped memory is never cleared: a reset only lowers its watermark to zero.
  - The kernel can also reset a piece that nothing derives from without making anything. seL4 has no such call, and no system call reaches it: the kernel's tests use it to leave a piece free and zero, and C16 may use it when the memory server takes an empty piece back (C11).
- **Cost.** This note will give, for each object type, its size in bytes, so that a size ([0058](../decisions/0058-jobs-and-budgets.md), rule 12) can leave room for kernel bookkeeping. The objects that later chunks add wait on their own questions, such as the small records' ([K02](#k02-small-kernel-records)); [K07](#k07-where-binding-copies-live-and-object-sizes) settled the sizes of the objects with binding copies. The objects so far, from C10 to C14 and C13b:

  | Object | Size |
  |---|---|
  | Untyped memory | 2^n bytes, from 4 KiB to 2^47 |
  | Frame | 4 KiB, 2 MiB or 1 GiB |
  | Page table, at any level | 4 KiB |
  | Address space | 8 KiB: its level-0 table, then a 4 KiB kernel record. The record is a 32-byte header, whose first word is the ASID word and whose other three are kept for C15 and C16, then 127 capability slots. Slot 0 is the park slot that deletion uses, and slots 1 to 126 hold the copies its mappings keep, until C15's mapping records replace them ([Kernel bindings that hold capabilities](#kernel-bindings-that-hold-capabilities)). The level-0 table needs all 512 entries for a 48-bit lower half, so the record can't live inside it |
  | CNode | 2^(n+5) bytes: 2^n slots of 32 bytes, n from 1 to 42 |
  | Endpoint | 64 bytes (C14): whether its queue holds receivers, the roots of its queue and of its queued senders' badge tree, and its next arrival number ([Ordered kernel queues](#ordered-kernel-queues)) |
  | Eventcount | 64 bytes (C14): its count, the root of its waiters' tree, its pending mark with its work-list core, and its work-list links ([Eventcount operations](#eventcount-operations)) |
  | Wait set | 2^k bytes, k from 7 to 12, aligned to its size (C14): its first half is its slot array, its second a 32-byte header and a 32-byte queue node per entry, so 1, 3, 7, 15, 31 or 60 entries ([Wait sets](#wait-sets); [K33](#k33-wait-set-size)) |
  | Thread | 2 KiB: eight capability slots, the saved registers with FP and SIMD, the scheduling state, and 768 bytes kept for later chunks (C12; [K07](#k07-where-binding-copies-live-and-object-sizes)). C14's IPC state takes the first 192 of them, at 0x500: its place on an endpoint's queue and badge tree, a queued message's info word and badge, its IPC buffer, its bound eventcount and the count it last saw, the wait set it waits on, and its eventcount node, 32-byte aligned at 0x560. The other 576 stay kept for C15, C16 and C70 |
  | Scheduling context | 2^n bytes, n from 8 to 12: a 192-byte header, then 16-byte refills, so 4, 20, 52, 116 or 244 refills (C12; [K15](#k15-the-size-of-a-scheduling-context)) |
  | Reply object | 128 bytes (C12): its donation links, its node in the tree of pending walks, and its work-list links ([Passive servers and taking a context back](#passive-servers-and-taking-a-context-back)) |
  | Scheduling control | No memory: it names a core |
  | Interrupt control | No memory: it names the interrupt controller (C13b) |
  | Interrupt handler | 128 bytes, an entry of the interrupt table taken at boot, never made from untyped memory: two slots, then its state (C13b; [K07](#k07-where-binding-copies-live-and-object-sizes)) |
  | ITS command queue | 64 KiB, aligned to its size (C13b; [K38](#k38-its-table-sizes)) |
  | ITS device table, ITS collection table | 2^n bytes, a power of two of whole pages of that table's ITS page size, aligned to its size; the device table at most 2 MiB (C13b; [K38](#k38-its-table-sizes)) |
  | ITS device | 2^n bytes, n from 9 to 12, aligned to its size: a 256-byte header, then the device's interrupt translation table (C13b) |

### Address-space layout

This section gives the mechanism behind [0048](../decisions/0048-kernel-memory-and-address-spaces.md), rules 3, 4 and 6.

- **Granule.** 4 KiB pages, with 2 MiB and 1 GiB block mappings where a range is aligned and has one set of attributes. Addresses are 48 bits in each half.
- **Lower half (`TTBR0`).** Each address space has its own translation tables and an ASID. The ASID width is 16 bits where `ID_AA64MMFR0_EL1.ASIDBits` says the processor supports it, and 8 bits otherwise. No job can exhaust the ASIDs ([0048](../decisions/0048-kernel-memory-and-address-spaces.md), rule 4), because they are given out by generation rollover, below, which settles [K01](#k01-asid-allocation).
- **Upper half (`TTBR1`).** It starts at `0xffff_0000_0000_0000`. It holds the kernel's image, at the base `0xffff_8000_0000_0000` that C05 chose, the stacks, the interrupt controller's frames and the UART, the boot framebuffer until it is retired ([0042](../decisions/0042-log-ring-and-panic-path.md), rule 6), and the direct map. The generic timer is reached through system registers and needs no mapping.

  | Virtual address | Holds |
  |---|---|
  | `0xffff_0000_0000_0000` + PA | The direct map, for physical addresses below 2^47 |
  | `0xffff_8000_0000_0000` | The kernel's image, at most 32 MiB. The boot core's stack and the log ring are in its `.bss` |
  | `0xffff_8000_4000_0000` | The device window, 1 GiB: the UART, then the boot framebuffer, from C13a the interrupt controller's frames, and from C13b its GICv2m frames and ITSes. Addresses are handed out in order, and each mapping keeps its physical address's offset within 2 MiB, so blocks can be used |
  | `0xffff_8000_8000_0000` | The per-core window (C12): a 256 KiB slot for each core, by its index in the core table. A slot holds an unmapped guard page, the core's 64 KiB entry stack, its scheduler data at the stack's top, its start record, another unmapped guard page and its 16 KiB emergency stack; the rest is unmapped. `mm::init` maps it page by page, with pages from the boot allocator |
- **The direct map.** It covers usable RAM and the ranges that hold the boot objects. It is never executable. The kernel image's range is mapped read-only. It leaves out the UEFI runtime regions and other firmware-reserved memory ([0039](../decisions/0039-no-uefi-runtime-services.md), rules 1 and 2), the seed's page, the framebuffer and all MMIO.
- **Attributes.** Kernel text is read-only and executable at EL1. Kernel read-only data is read-only. Everything else in the upper half is read-write and never executable. Every kernel mapping is UXN, and every user mapping is PXN. The kernel refuses a user mapping that is both writable and executable. PAN is set where the processor implements it (Armv8.1 and later).
- **Memory types.** `MAIR_EL1` stays as M1 set it: attribute 0 is Device-nGnRE, 1 is normal write-back, 2 is normal non-cacheable.
  - The image, the direct map and every translation table are normal write-back memory, inner shareable.
  - The UART is Device-nGnRE.
  - The boot framebuffer is normal non-cacheable, so scan-out needs no cache maintenance. It isn't in the direct map, so it has no alias with other attributes. Its cacheability changes at the switch, since the firmware had it write-back. So the kernel cleans and invalidates its range by address (`DC CIVAC`, then `DSB SY`) after the switch and before the console first draws.
  - The memory type of a user mapping follows the frame, never the caller: RAM is normal write-back and inner shareable, as the direct map has it, and device memory is Device-nGnRE. Whether device memory objects may choose non-cacheable or write-combining memory is C15's.
  - The kernel sets the access flag in every leaf. `TCR_EL1.HA` and `HD` stay 0, so there is no hardware access-flag or dirty-bit management.
- **Descriptors.**
  - Kernel mappings are global and always UXN. Text is read-only at EL1 (AP = `10`) and executable. Everything else is PXN: read-only data is AP = `10`, data and `.bss` AP = `00`.
  - User mappings are non-global, always PXN, and open to EL0 (AP[1] = 1). Read-write is AP = `01` and UXN. Read-only is AP = `11` and UXN. Read-execute is AP = `11` without UXN. Write with execute is refused, and so is execute on device memory, which is always UXN.
  - As a backstop for W^X, table descriptors carry UXNTable in the upper half and PXNTable in user tables. `TCR_EL1.HPD0` and `HPD1` stay 0, so the hardware honors them.
  - Software bit 55 marks every user mapping of device memory, and every mapping in the device window. The walk in [Access to user memory](#access-to-user-memory) reads it.
  - With the 4 KiB granule, the encoding `0b01` is a block at levels 1 and 2 only. At level 0 it is invalid and at level 3 reserved, and the kernel's own walks treat both as invalid. The kernel makes no leaf at level 0.
- **Registers.**
  - `TCR_EL1` is as M1 set it, plus `AS` = 1 where `ID_AA64MMFR0_EL1.ASIDBits` is `0b0010` (16-bit ASIDs), and `A1` = 0, so the ASID is the one in `TTBR0_EL1`. `EPD0` stays 0. With no user address space active, `TTBR0_EL1` holds an empty table and ASID 0, as Linux's `reserved_pg_dir` does, so no walk can make a lower-half TLB entry. The kernel writes `TCR_EL1` only at boot.
  - `SCTLR_EL1` adds `WXN`, so the hardware treats any writable mapping as execute-never.
  - Where `ID_AA64MMFR1_EL1.PAN` isn't 0, the kernel clears `SPAN`, so every exception taken to EL1 sets PAN, and sets `PSTATE.PAN` at boot. It never clears PAN. The Pi 4's Cortex-A72 has no PAN, and `SPAN` stays 1 there. [0048](../decisions/0048-kernel-memory-and-address-spaces.md), rule 5 makes the kernel safe without it, and whether to emulate it is C78's (rule 6).
- **ASIDs.** They are given out by generation rollover, as Linux on arm64 does (`arch/arm64/mm/context.c`). So any number of address spaces share the ASIDs, and no job can exhaust them, whatever user space does. This settles [K01](#k01-asid-allocation).
  - ASID 0 is never given out. It tags "no user address space".
  - Each address space keeps an ASID word in its kernel record: a generation, and its ASID. A word of 0 means it has never had one.
  - The allocator keeps the current generation, a bitmap of the numbers used in it, and for each core the space it runs and the space it ran at the last rollover, each with its word. It tracks 8 cores, the kernel's core bound, which the kernel checks equals its core table's and its lock's. Each core activates and deactivates under its own index (C12).
  - **Activating** an address space on a core:
    1. If its word is of the current generation, it uses that number.
    2. Otherwise it keeps its old number if that was reserved for this same space at the last rollover, as Linux's `check_update_reserved_asid` does, or if no one uses it in this generation. Else it takes the next free number.
    3. If none is free, the generation rolls over. Every number is freed except 0 and the number each core is running, the current core's included, which stay reserved for the spaces running there. Then `TLBI VMALLE1IS`, `DSB ISH` and `ISB`.
    4. The kernel writes `TTBR0_EL1` with the space's level-0 table and its ASID in bits 63:48, then issues `ISB`.
  - **Deactivating** writes `TTBR0_EL1` with the empty table and ASID 0, then issues `ISB`.
  - A space that runs on another core across a rollover keeps its number there, and its word moves to the new generation when it is next activated anywhere. So one address space never has two live ASIDs, and no number is given to a second space while a core still runs the first under it. Until then its word may be of an old generation while it runs, so TLB maintenance uses the word's number whatever its generation ([Cross-core signals and TLB maintenance](#cross-core-signals-and-tlb-maintenance)).
  - **Releasing** a destroyed address space, which no core may be running: `TLBI ASIDE1IS` with its number, whatever its generation, then `DSB ISH`. The number is freed if its generation is current. First, every other core whose `TTBR0_EL1` holds the space, running a thread in it or idling after one, deactivates it, through a remote call ([Cross-core signals and TLB maintenance](#cross-core-signals-and-tlb-maintenance)), so no walker reads its tables once their memory can be reused (C12).
  - All of this runs under the kernel lock. QEMU flushes its whole TLB whenever `TTBR0_EL1` changes ASID, so it can't show a stale translation after a rollover. The rollover is checked by host tests of the allocator instead, against a model of which spaces can have TLB entries under which number. Invalidation after an unmap is checked in QEMU, which keeps a translation until a `TLBI` drops it: a test reads a page with an unprivileged load (`LDTR`), remaps the address to another frame, and reads it again. The test alone does this; the kernel never dereferences a user address ([0048](../decisions/0048-kernel-memory-and-address-spaces.md), rule 5).
- **Mapping and unmapping.** Every user mapping is made through one encoder, so the rules above hold for all of them.
  - A user address space is an object of its own, made by retype: its level-0 table, then its kernel record ([Untyped memory and kernel records](#untyped-memory-and-kernel-records)). Each further table is a page retyped from the memory of the address space's job when a mapping first needs it ([0048](../decisions/0048-kernel-memory-and-address-spaces.md), rule 1). Until C16, Map takes them from an untyped capability the caller presents, whose piece must contain the address space itself (C11). The address space then descends from that capability, so the piece can't be reset while the space lives, and once the space is destroyed nothing reaches its tables. The tables come from the piece's watermark and get no capability. With jobs, C16 takes them from the job's pieces.
  - The kernel's one encoder maps a frame with blocks where the virtual address and the frame are aligned to the block's size, and with pages otherwise. Only Map through a capability reaches it from outside the kernel, and that always gives an aligned address, so the page fallback serves the kernel's own tests.
  - Map through a frame capability (C11, until C15's memory objects) needs the virtual address aligned to the frame's size, as seL4 requires, so every such mapping is one leaf and removing it clears one entry. It needs the read right on the frame for any mapping, the write right on the frame for a writable one, and the write right on the address space. Map keeps a copy of the frame capability as the mapping's binding ([Kernel bindings that hold capabilities](#kernel-bindings-that-hold-capabilities)). Deleting that copy, directly or by revoking the frame, its untyped memory or the address space's, unmaps the range and invalidates the TLB under the space's ASID. Unmapping a range revokes and then deletes the bindings inside it, so the copies derived from them go too, and refuses a range that cuts a mapping.
  - A mapping never replaces a valid entry. A request that would, or that is writable and executable, or executable device memory, is refused before any entry is written. If the job runs out of memory for a table partway, what was mapped is unmapped again before the call fails.
  - An unmap that would cut a block in two is refused. Tables that an unmap leaves empty stay until the address space goes, since each is an object of its own.
- **Relocation first.** The kernel builds these tables only after the stub has applied its relocations, so read-only protection starts after relocation ([0035](../decisions/0035-toolchain-image-linkage-and-esp-layout.md), rule 3).
- **Bootstrap tables and the switch.** M1's early tables in `entry.rs` become bootstrap tables, which run the kernel only until the switch.
  - **They map the kernel's image and nothing else**, so even before the switch the kernel never maps the UEFI runtime regions or other firmware-reserved memory ([0039](../decisions/0039-no-uefi-runtime-services.md), rule 1), or the seed's page ([0048](../decisions/0048-kernel-memory-and-address-spaces.md), rule 2). The identity map in `TTBR0_EL1` covers only the image's first 2 MiB, which hold its text, wherever the stub put it. The high map covers the image from its first page to its last, with 2 MiB blocks where a whole block lies inside it and pages at its end.
  - **They are W^X too**, so the invariant holds from the first instruction with the MMU on. The identity map and the high map share one level-3 table for the kernel's first 2 MiB, with text read-only and executable and the rest read-write and PXN. The rest of the image is read-write and PXN. `kernel/link.ld` asserts that text fits in 2 MiB, and that the image fits in 32 MiB.
  - **The boot window.** Right above the image's 32 MiB, `_start` links four empty level-3 tables into `TTBR1_EL1`: 8 MiB of page slots, as Linux's early fixmap has. Before the switch the kernel maps there, one page at a time, exactly what it must reach: the boot information and the device tree read-only, the UART as device memory, and each page of its new tables read-write. Slots are used once and never reused, so no entry changes from one valid descriptor to another, and no TLB maintenance is needed before the switch. The pages of the tables may be anywhere in usable RAM. A memory map that needs more than 1024 pages of tables, or a window too small for the boot information and the device tree, stops the boot.
  - **The kernel builds its own tables** after relocation, with pages from the boot allocator, written through the boot window.
  - **A trampoline replaces `TTBR1_EL1`.** It runs from the identity map, as Linux's `idmap_cpu_replace_ttbr1` does. It points `TTBR1_EL1` at an empty table, invalidates every TLB entry, then points it at the new tables. So no TLB ever holds entries from both sets (break-before-make), and a change of block size or attributes can't conflict.
  - **The kernel moves to upper-half addresses.** It finds the new addresses of the boot information, the device tree and the framebuffer while the boot window still maps the boot information. The boot window goes with the bootstrap tables at the switch, so the console moves to the UART's address in the device window as soon as the trampoline returns, before anything can print.
  - **Then it retires the identity map.** `TTBR0_EL1` gets the empty table and ASID 0, `SCTLR_EL1` gets `WXN`, and PAN is set where there is PAN. Every TLB entry is invalidated.
  - From then on the lower half belongs to user space, and nothing reads a physical pointer.
- **TLB maintenance** is in [Cross-core signals and TLB maintenance](#cross-core-signals-and-tlb-maintenance).

### Access to user memory

This section gives the mechanism behind [0048](../decisions/0048-kernel-memory-and-address-spaces.md), rule 5. The kernel reaches user memory only through its direct map, after a walk of the address space's tables in software. So it never dereferences a user address, and never takes a page fault.

**Reading.** For a word wait ([Word waits](#word-waits)) or a debugger's read ([Debugger access to threads and memory](#debugger-access-to-threads-and-memory)), the kernel:

1. walks the address space's tables in software, holding no lock but the kernel lock;
2. fails at once with "not resident" if the walk finds no frame mapped there;
3. fails at once with "not RAM" if the address is mapped to a device memory object, so it never reads MMIO;
4. otherwise reaches the frame through the direct map.

The caller of a call that failed with "not resident" touches the page in user mode, which faults to the pager under the mapping's fetch timeout ([Waiting for a page](#waiting-for-a-page)), and retries. A debugger can't touch a page in another address space ([K69](#k69-a-debugger-read-of-a-page-that-isnt-resident)).

**Writing.** Before any write the kernel makes to user memory, such as a received message in an IPC buffer or a debugger's write:

1. The write must go through a mapping with the write right, or, for a debugger, into a memory object for which it presents a capability with the write right, as it does for the private clone that holds software breakpoints ([Software breakpoints in a private clone](#software-breakpoints-in-a-private-clone)). Anything else is refused.
2. If the page is shared copy-on-write, the written object takes a frame of its own from its own job, and the page is copied into it. If that job has no free memory, the call fails at once with "no memory". No memory request is sent.
3. The kernel writes through the direct map, and marks the page dirty in its object's page tracking, as a user write would. So Query and Clean see the write.

**The walk (C10).**

- The kernel walks the address space's tables through its direct map, level by level, with the 4 KiB granule's encodings: an encoding the hardware treats as a fault is "not resident" too ([Address-space layout](#address-space-layout)).
- An address at or above 2^48 isn't in the lower half, and is refused.
- An invalid entry at any level is "not resident".
- A leaf with the device bit is "not RAM".
- As defense in depth, the kernel then checks the frame against its direct map. A read needs the frame in the direct map. A write needs it in the direct map's read-write part. A frame the direct map doesn't cover is "not RAM". A write to a frame the direct map holds read-only, such as a boot object's, is refused, never attempted, so a wrong mapping can't make the kernel fault.
- A write needs a mapping writable at EL0, which is step 1 of Writing.
- A span is checked page by page before any byte moves, so a call moves all of its bytes or none.
- The bytes move with volatile accesses through the direct map, aligned words as words and the rest as bytes. User memory is shared with threads outside the kernel's own memory model: a thread on another core may write the frame meanwhile, and the copy then holds some mix of old and new bytes, never a fault.
- Marking pages dirty and breaking copy-on-write come with memory objects (C15). C14's IPC buffer registration names an unmapped page "not mapped" and a frame outside RAM "not RAM"; the names of the word waits' results are C15's ([K30](#k30-results-and-error-names)).

**IPC buffers** are pinned when they are registered, so the kernel can always write a received message ([IPC buffers](#ipc-buffers)). Eviction, decommit and reclaim skip a pinned frame ([0057](../decisions/0057-memory-objects-and-the-pager-protocol.md), rule 8).

## Capabilities

### Capability spaces and lookup

This section gives the mechanism behind [0049](../decisions/0049-capability-spaces-rights-and-revocation.md), rule 1.

- **CNodes.** A CNode is an array of 2^n slots, made by retyping untyped memory. As in seL4 on AArch64, a slot is 32 bytes and n runs from 1 to 42, so a CNode is 64 bytes to 2^47 bytes, the largest piece (C11).
- **A slot** holds one capability and the links that place it in the derivation tree ([Derivation and revocation](#derivation-and-revocation)). It is four words, as seL4's `cte_t` is: two for the capability; then the previous slot in the tree's list with the slot's depth in the tree; then the next slot. All four words zero is an empty slot, so a CNode made from free memory, which is zero, starts empty. A capability records the object's type, its physical address, its rights and, where the type has one, its badge, bit-packed as seL4 packs `cap_t`. The bit layout is the kernel's own; the numbers the ABI reports for each kind are C17's ([K28](#k28-message-and-buffer-layout); [K30](#k30-results-and-error-names)).
- **Lookup.** A capability address is a 64-bit word and a depth. Lookup starts at the thread's root CNode. At each CNode it consumes the guard bits that the CNode capability carries, then n bits of index, until the depth is used up. This is seL4's guarded lookup. A failed lookup is a capability fault on a fault path ([Fault delivery](#fault-delivery)), and an error result for a system call.
  - A guard is 0 to 63 bits, as seL4 on 64-bit keeps its size in six bits, and a CNode capability's guard and radix together are at most 64 bits. Mint and mutate check both (C11).
  - Lookup has seL4's two modes. A CNode operation names a slot with an explicit depth, from 1 to 64, which must be used up exactly. An invocation names a capability with depth 64, and lookup stops at the first capability that isn't a CNode.
  - Each level consumes at least one bit, so a lookup ends after at most 64 levels, even through a CNode that holds its own capability.
- **A thread's root CNode** is held in a slot of the thread, as seL4's `tcbCTable` is, so revoking it also reaches the thread's binding ([Kernel bindings that hold capabilities](#kernel-bindings-that-hold-capabilities)).
- **Receive slots.** A receiver names up to three empty slots for the capabilities a message carries, in its IPC buffer, as seL4 names its one receive slot there ([Capability transfer](#capability-transfer)).
- **Identify.** A thread can ask for the kind of object a capability in its own space names, and the capability's rights. Generated stubs use it to check the rights a call received, and the network server to decide how to translate a capability between nodes ([0047](../decisions/0047-the-kernel-follows-sel4.md), rule 3; [0066](../decisions/0066-capability-parameters-and-server-streams.md), rules 1 and 4). It reports the kind and the rights only, never a badge or an ID ([0050](../decisions/0050-ids-for-kernel-objects.md), rule 1). An empty slot and a zombie both report the null kind. Untyped and CNode capabilities carry no rights, as in seL4, so identify reports none for them (C11). Whether it is a published method of the capability-space interface or internal to `aspis-rt` is open ([K75](#k75-the-identify-operation)).

### Rights by object type

[0049](../decisions/0049-capability-spaces-rights-and-revocation.md), rule 2 fixes four rights, and their meaning on the object types other records rely on. A copy may drop rights, never add them. This table collects what each right allows, and says where it comes from. Where a cell says "seL4", the right means what it means for the matching seL4 object.

| Object | Read | Write | Grant, grant-reply | Source |
|---|---|---|---|---|
| Endpoint | Receive | Send | Grant: send capabilities. Grant or grant-reply: call | seL4; [0054](../decisions/0054-ipc-endpoints.md), rule 7 |
| Reply object | — | — (replying needs no right beyond holding the reply capability, as in seL4 MCS) | Grant: the reply may carry capabilities | seL4 MCS; [0054](../decisions/0054-ipc-endpoints.md), rule 7 |
| Eventcount | Read, wait, add to a wait set, bind to a thread | Advance, bind an interrupt handler | — | [0049](../decisions/0049-capability-spaces-rights-and-revocation.md), rule 2; [0053](../decisions/0053-eventcounts.md), rules 2, 4, 5 and 8 |
| Wait set | Wait (C14; [K32](#k32-rights-on-wait-sets)) | Add and remove entries (C14; [K32](#k32-rights-on-wait-sets)) | — | [0053](../decisions/0053-eventcounts.md), rule 4 |
| Thread | Read state and registers | Suspend, resume, write registers, debug, cancel a wait, set fault and timeout endpoints, register the IPC buffer, bind an eventcount | — | [0049](../decisions/0049-capability-spaces-rights-and-revocation.md), rule 2 |
| Frame, presented to register an IPC buffer (C14, until C15) | — | Register it ([K29](#k29-ipc-buffer-registration-and-capabilities)) | — | seL4's `tcbBuffer` |
| Address space | Read resident memory; list mappings as descriptions | Map, unmap, write resident memory through writable mappings, list mappings with capabilities | — | [0049](../decisions/0049-capability-spaces-rights-and-revocation.md), rule 2; [0057](../decisions/0057-memory-objects-and-the-pager-protocol.md), rule 3 |
| Memory object | Map readable or executable; clone an immutable or pager-backed object | Map writable; make a snapshot clone of an anonymous object; make a clone of a clone; decommit a range of an anonymous object, any clone included | — | [0049](../decisions/0049-capability-spaces-rights-and-revocation.md), rule 2; [0057](../decisions/0057-memory-objects-and-the-pager-protocol.md), rules 3, 4 and 8 |
| Job | Open ([K53](#k53-rights-on-a-jobs-capability)) | Open ([K53](#k53-rights-on-a-jobs-capability)) | — | [0058](../decisions/0058-jobs-and-budgets.md), rule 9 |
| Frame (C11, until C15's memory objects) | Map readable or executable | Map writable | — | seL4 |
| CNode, untyped memory, scheduling context, scheduling control, interrupt control and handler | seL4 | seL4 | seL4 | [0047](../decisions/0047-the-kernel-follows-sel4.md), rule 1 |
| ITS device | — | — | — | No rights, as untyped memory (C13b) |

Untyped and CNode capabilities carry no rights, as in seL4: a copy of one keeps none, and identify reports none. A capability that listing yields for a mapping carries the read right, and the write right only if the mapping is writable. Execute is an attribute of a mapping, never a right. Making an object needs no job capability: the object belongs to the job whose untyped memory it is made from. The one exception is a child job, made through its parent's capability ([Job capabilities](#job-capabilities)).

### Derivation and revocation

This section gives the mechanism behind [0049](../decisions/0049-capability-spaces-rights-and-revocation.md), rule 4.

- **The derivation tree.** As in seL4's mapping database, the slots are linked in a list, in a depth-first order of the tree. Unlike seL4's, each slot records its depth in the tree, and a copy, a badged copy, a transfer, a binding and a retype each insert the new capability right after the one it came from, one level deeper, as its child ([How far the kernel follows seL4](#how-far-the-kernel-follows-sel4)). C11 settled this.
  - A capability b descends from a when b lies in the run of slots right after a, each deeper than a, with no barrier at a's depth or shallower (below), and related to it: inside a's range when a is untyped memory; an interrupt handler or a handler's zombie when a is interrupt control, as seL4's `sameRegionAs` relates `IRQControl` to every `IRQHandler` (C13b); otherwise naming the same object, and carrying a's badge when a is a badged endpoint.
  - A derivation more than 65,535 levels deep is refused.
  - Deleting a capability that has children leaves the children in place, at their depth, and records a *barrier* on the slot after it: the deleted capability's depth. A slot's barrier is the shallowest depth among the capabilities deleted between it and the slot before it, while it lay in their runs; it is kept in the slot's fourth word, beside the next link. A run stops at a slot whose barrier is at the run's own depth or shallower. So the children stay in the run of every ancestor that remains, and join no other capability's run: revoking a capability deletes exactly its descendants, never a sibling's or a sibling's copies, even when they name the same object. A delete does O(1) work, since no depth is lowered (C11).
  - The cost is depth. A capability keeps the depth it was made at after its ancestors go, so a chain of copies, each made from the last and the last then deleted, deepens by one per link.
  - Every capability to one object is contiguous in the list: an object's first capability is inserted after its untyped memory (a handler's, which lives in boot memory, after interrupt control), each copy after its source, and a removal keeps the rest together. So a capability is the last to its object when neither neighbor names the same object, as seL4's `isFinalCapability` checks.
- **What can't be derived.** As in seL4, an untyped capability that has children can't be copied, and a zombie can't. Scheduling control copies like any capability, as in seL4 17.0.0, whose `deriveCap` (`src/object/objecttype.c`) returns it unchanged: a copy is a child, so its holder can hand control on and take it back by revoking (C12). Interrupt control doesn't copy, as seL4's `deriveCap` refuses it; it can be moved (C13b). Handler capabilities copy, as in seL4. Handlers, their copies and their zombies descend from the interrupt control capability, as seL4's `sameRegionAs` relates them, so revoking it deletes every handler and finishes any handler zombie a deferral left. A handler lives in boot memory, so that revocation is the only one that reaches it. The ITS's shared tables can't be copied, and an ITS device's object copies like any object. A thread's copy of an endpoint or a scheduling context copies as the plain capability, without its binding role, as a child of the thread's copy (C12). A copy of a mapping's frame copy is the frame without its mapping, as seL4's `deriveCap` clears a frame capability's mapping, and a child of the mapping's copy: revoking the mapping's copy, or anything it derives from, reaches it, and Unmap revokes the mapping's copy before it deletes it. A copy keeps its source's badge. Mint may badge only an unbadged endpoint, and mutate changes only a CNode's guard, as seL4's `updateCapData` does.
- **Revoke** deletes every descendant of a capability, in the tree's list order, most recently derived first, as seL4's `cteRevoke` does, and leaves the capability itself. It keeps no state of its own: each unit of work takes the first descendant afresh and takes one unit of deleting it. If the capability itself lies in an object that a descendant names, the revocation deletes it partway and stops, as seL4's does, and its remaining descendants stay under its parent.
- **Delete** removes one slot. If the capability is a binding, its unbind step runs first, whether or not it is the last capability to its object ([Kernel bindings that hold capabilities](#kernel-bindings-that-hold-capabilities)). When it removes the last capability to an object, the object is destroyed, and each type's destruction step runs: an endpoint's queued threads are released, an eventcount's waiters are woken, a thread's bindings are dropped, and so on. Each released send, call, receive or wait returns "object destroyed", except that an eventcount waiter whose target the count has reached gets the count, as a wake does ([K30](#k30-results-and-error-names), settled in part with C14). A queued fault is never released so: see Queue zombies, below.
- **Zombies.** When the last capability to an object with slots (a CNode or an address space; from C12 also a thread, from C14 a wait set, and from C13b an interrupt handler) is deleted, it becomes a zombie in place and keeps its place in the tree, so the object's untyped memory can't be reset until the object is finished. Zombie(o, n) means that slots 0 to n − 1 of o's slot array are still to clear; slots n and up are empty, but for the zombie's own slot if it lies there. A CNode's slot array is the CNode; an address space's is its record's 127 slots. Slot 0 of each array is its *park slot*, which never holds a binding. A deletion runs from the slot S it started at. One step at a slot s that holds Zombie(o, n), with e the end slot o[n − 1] and o's park slot o[0]:
  1. If n is 0, o's destruction step runs and s is emptied.
  2. If e is s itself, or empty, n drops by 1.
  3. If e holds a capability that isn't the last to its object, or is the last to an object without slots, e is deleted in place, as Delete says, and n drops by 1.
  4. If e holds the last capability to an object p with slots, its unbind step runs if it is a binding, and e becomes Zombie(p) in place.
  5. If e holds Zombie(p, m):
     - if m is 0, the kernel takes one step at e instead, in place, which finishes p there;
     - else, if s lies among o's own slots, the kernel takes one step at e instead, in place;
     - else, if n is 1, s is S, and S doesn't lie among p's slots, the kernel takes one step at e instead, in place (a delegated step, which delegates no further);
     - else, if n is 1, o is finished, s is emptied, and Zombie(p) moves into s (a hand-over). At S this happens only when S lies among p's slots: a cycle that the deletion entered;
     - else, if p's park slot is s or S, o's park slot and e swap contents;
     - else o's park slot takes Zombie(p), p's park slot takes what o's held, and e takes what p's held.
- **Queue zombies** (C14). An endpoint or an eventcount has no slots, but it may have waiters. When its last capability is deleted, it becomes Zombie(o, 1) in place, with an empty slot array, which means that o's queue is still to drain. Each step at it releases one waiter, which returns "object destroyed" ([K30](#k30-results-and-error-names)), but an eventcount waiter whose target the count has reached gets the count, as a wake does; the step that leaves no waiter, or finds none, finishes o and empties the slot. A queued fault is never among the waiters. A fault is queued only through the faulting thread's own copy of the endpoint, in its slot 3 or 4, and that copy is a capability to the endpoint, so the endpoint can't become a zombie while it exists. Deleting the copy, last or not, runs its unbind step first, which withdraws the fault with [K50](#k50-a-fault-in-flight-when-its-endpoint-is-unset)'s outcome: the thread is suspended and the fault logged, or, for a timeout endpoint, it waits for its refill or strands silently. `kipc`'s drain handles a queued fault all the same, defensively, as a withdrawal with no result. So deleting an idle endpoint takes two units. An eventcount's finish first takes it off the work list it is on ([K24](#k24-batches-of-interrupt-work)). The rules above never read a queue zombie's words. Rule 5 steps a nested queue zombie in place, wherever it lies: at o's end slot, at a park slot or at S. Nothing is handed over or deferred to it, since it has no slots, and its step never recurses. This departs from seL4's `cancelAllIPC` ([How far the kernel follows seL4](#how-far-the-kernel-follows-sel4)).
- **A wait set's zombie** (C14) ends the wait on the set, if one is in progress, with "object destroyed", when it is made: it unlinks the waiter from each entry's eventcount, as many units as nodes it unlinks. Then its entry slots clear as any zombie's do, each entry's unbind step taking the entry's node out of its eventcount's tree if it is still there.
- **A thread stops first** (C12). When the last capability to a thread is about to become a zombie, before any of its slots is cleared, the kernel stops the thread for good: it takes it out of its run queue and its deadline tree, ends its wait, and marks it dead, as seL4's `finaliseCap` suspends a thread when it makes its zombie. A thread that runs on another core is stalled there first. So the thread never runs while its zombie clears its slots, perhaps across preemptions, and its slots' unbind steps log nothing ([K50](#k50-a-fault-in-flight-when-its-endpoint-is-unset)). The donated call it serves, and the one it waits on, go back as a take-back does ([Passive servers and taking a context back](#passive-servers-and-taking-a-context-back)).
- **Why deletion ends, and is complete.**
  - Each object becomes a zombie at most once.
  - The zombies that rule 5 sets aside wait on a stack: o's park slot, then the park slot of each zombie on it. A zombie joins the stack only from e, which is never the park slot of a zombie already on it, so it joins at most once. It leaves only by a hand-over, which finishes the object above it.
  - A zombie whose n is 0 has swept every slot, its park slot included, so nothing may be moved into its slots: rule 5 finishes it where it is before any swap, deferral or hand-over.
  - A queue zombie's step releases one waiter. A zombie can't be named, so no thread joins its queue, and the queue only shrinks (C14).
  - Every other step deletes a capability or lowers some n. So a deletion takes O(slots + objects + waiters) steps, each with bounded work: no recursion beyond one step at e, which never recurses further, and no memory of its own.
  - When o's park slot is all that is left, S keeps Zombie(o) and the delegated steps clear the stack in o's park slot: a hand-over there finishes the object on top and brings up the one below, and a delegated step never moves S's contents, since a park slot that is S takes a swap instead of a deferral. So S keeps Zombie(o), with its place in the tree, until o and every object that only it reached are finished. Only a cycle that S lies in, objects holding each other's last capabilities with S among their slots, hands over into S, and S is then emptied when the cycle is finished whole. This departs from seL4's `reduceZombie` ([How far the kernel follows seL4](#how-far-the-kernel-follows-sel4)).
  - Another deletion may adopt S's zombie: when S lies in an object that another deletion clears, that deletion's step at S defers or hands over S's zombie, which it then finishes. So a delete returns once its slot is empty, and the object it made a zombie is finished by it, or by the deletion that adopted it. So a completed delete doesn't mean that the object's destruction step has run, and no chunk takes it to: C12 stops a thread at the zombify hook, before any slot is cleared, and finishes it only in the destruction step.
- **What moves.** Only zombies and the contents of park slots move, each with its place in the tree, as seL4's `cteSwap` moves them. Since a park slot never holds a binding, a binding never moves, and its unbind step may find its object from the binding slot's address. A binding's unbind step runs when its capability is deleted, or first made a zombie, and depends only on the capability, never on the slot's index. C12 and C14 keep this rule for the bindings they add; C13b's handler keeps a plain copy of its eventcount, with no unbind step.
- **Any operation may step any zombie.** Each zombie needs only its own object. A revocation that reaches a waiting zombie through the tree steps it where it is, and the deletion it waits in stays consistent. A revocation keeps no state between units, and a descendant it made a zombie keeps its place among the revoked capability's descendants until its object and every object only it reached are finished, so a restarted revocation does exactly what an unpreempted one does. The one exception is a cycle that the descendant's slot lies in: the hand-over gives the slot the nested zombie, with its place among its own untyped memory's descendants, and the revocation goes on without it. What is left of the cycle can be named by no lookup, and is an unreachable cycle, as below.
- **Unreachable cycles.** Objects that hold each other's last capabilities, and that nothing else reaches, can't be named by any lookup. As in seL4, they stay until a revocation of their untyped memory reaches them and finishes them. Their memory is never reused before then, since their capabilities keep their place in the tree. What a thread's deletion of its own root leaves, when a preemption point stops it after the thread was stopped, is unreachable too, and waits the same way: the old root, if it isn't finished yet, and the thread, and every object that only their slots not yet cleared reach; once the deletion has handed the thread's zombie over into its own slot 1, only the thread is left ([The kernel lock and long operations](#the-kernel-lock-and-long-operations)).
- **Boot objects are never destroyed** ([0048](../decisions/0048-kernel-memory-and-address-spaces.md), rule 2; [0049](../decisions/0049-capability-spaces-rights-and-revocation.md), rule 4). The kernel keeps the original capability to each boot object in a kernel page that no capability names, so no lookup reaches it, as a root of the tree. What the root server holds are copies, its children. A delete or a revocation through them never removes the last capability, so no boot object's destruction step runs. C11's boot objects are the boot CNodes ([The boot capability space](#what-the-root-server-receives)); later chunks keep their boot objects' originals the same way. Interrupt control (C13b) is the exception: it names no memory and doesn't copy, so root slot 6 holds the root of the tree itself, as seL4's root task holds IRQ control. Deleting it destroys nothing, and its handlers stay.
- **Preemption.** Revoke and delete are long operations. One step of a deletion is one unit of work, or more when it ends waits ([The kernel lock and long operations](#the-kernel-lock-and-long-operations)). At each preemption point the kernel leaves its progress in the tree itself and in its zombies: the descendants already deleted are gone, and each zombie records the slots still to clear. So a restarted revoke continues with the descendants left, and a restarted delete with whatever its slot holds, until the slot is empty, as in seL4.
- **Memory reuse.** A destroyed object's memory can be retyped again once every object made from its untyped piece is gone. seL4's untyped memory is a watermark allocator, which is why jobs hold memory in page-sized pieces ([0058](../decisions/0058-jobs-and-budgets.md), rule 4).
- **The ITS exception** (C13b). The ITS's command queue, device table and collection table stay while the ITS uses them ([0055](../decisions/0055-interrupt-objects.md), rule 4). The kernel retypes them from the untyped memory the root server presents into slots of the interrupt table's header page, which no capability names, as children of that untyped capability. No lookup names those slots and no object's slot array holds them, so no deletion reaches them, and their destruction step is a kernel bug that panics. A revocation, of that untyped capability or of any ancestor, steps past them: at each unit it takes the first descendant that isn't an ITS table, stepping past at most three, and when only they are left it ends with success, and reports how many it kept ([K40](#k40-a-revocation-that-meets-an-its-table)). They stay among the descendants of that untyped capability, or, once it is gone, of its nearest surviving ancestor, so no piece that holds them is ever reset under the ITS. When no ancestor is left, as when the root server deletes the boot piece they came from, they descend from no capability, so no untyped capability covers their memory and it is never retyped. A move of one is refused, as a copy is, and a run of more than three of them is a kernel bug that panics. They are made from the root job's memory, and the root job never ends, so ending any other job never meets them. A device's interrupt translation table isn't an exception: its object's destruction step first sends `DISCARD` for each of its events that still has a handler, then `MAPD` with V clear, then `SYNC` to each of its cores' redistributors, and waits for the ITS to finish, before its memory goes back ([MSI and the GICv3 ITS](#msi-and-the-gicv3-its)).

### Kernel bindings that hold capabilities

[0049](../decisions/0049-capability-spaces-rights-and-revocation.md), rule 4 says that every lasting reference the kernel keeps from a presented capability holds a copy of that capability, as a child of it. Revoking or deleting the copy removes the binding. seL4 keeps a thread's references this way, in slots of the thread object (`tcbCTable`, `tcbVTable`, `tcbBuffer`, `tcbFaultHandler` and `tcbTimeoutHandler` in 17.0.0's `include/object/structures.h`).

| Binding | Where the copy lives | What removing it does |
|---|---|---|
| A thread's root CNode and address space | Thread slots 1 and 2 (C12) | As in seL4: the thread can't run until new ones are set. They are plain copies, not bindings: the kernel checks for both whenever it decides where the thread belongs, and again before it runs a queued thread, since deleting a copy doesn't move the thread |
| A thread's fault endpoint | Thread slot 3, a binding (C12) | The thread has no fault endpoint. Its next fault suspends it and is logged ([Fault delivery](#fault-delivery)). A fault still queued there is withdrawn, and the thread suspended and the fault logged ([K50](#k50-a-fault-in-flight-when-its-endpoint-is-unset)) |
| A thread's timeout endpoint | Thread slot 4, a binding (C12) | The thread gets no timeout or context-withdrawn faults. Removing it is always allowed, even while the thread runs on a donated context. A timeout fault still queued there is withdrawn, and the thread waits for its refill instead ([K08](#k08-removing-a-binding-in-use)) |
| A thread's scheduling context | Thread slot 5, a binding (C12) | If the context is out on a donated call, it is taken back first, as a cancel of the thread's call ([Passive servers and taking a context back](#passive-servers-and-taking-a-context-back)). Then the thread loses its own context, and can't run until it gets one again |
| A thread's bound eventcount | Thread slot 6, a binding (C14) | The eventcount is unbound, and the thread's receives no longer report its advances. A receive in progress goes on, on the endpoint alone |
| A wait-set entry's eventcount | A slot of the wait set, one per entry, a binding (C14) | The entry leaves the set. A wait in progress goes on on the other entries; if no entry is left linked, it ends at once with an empty mask ([K08](#k08-removing-a-binding-in-use)) |
| An interrupt handler's eventcount | Slot 1 of the handler's entry, a plain copy that the interrupt path checks (C13b), as seL4 keeps a handler's notification in its slot of the interrupt CNode | Interrupts on that handler advance nothing: the first is masked and logged once, as an unbound handler's is, and the interrupt stays masked until a new eventcount is bound and the driver acknowledges through the handler. A rebind's deletion of the old copy doesn't unbind: the entry is marked replacing until the new copy is in slot 1, an edge-triggered interrupt or MSI that fires meanwhile isn't masked, and the new eventcount advances once for it ([Interrupt handlers](#interrupt-handlers)) |
| A mapping's memory object | The mapping record ([Memory objects and mappings](#memory-objects-and-mappings)) | The range is unmapped, as revoking an seL4 frame capability unmaps the frame. Capabilities that listing yielded for the mapping are its descendants, and go with it when it is unmapped or revoked ([K42](#k42-capabilities-yielded-by-listing)) |
| A thread's IPC buffer | Thread slot 7, a binding (C14): a copy of the capability that backs the buffer's page ([K29](#k29-ipc-buffer-registration-and-capabilities)) | The buffer is unregistered. Until another is registered, messages to and from the thread are cut to their four register words, and carry no capabilities |
| A frame's mapping (C11, until C15's memory objects and mapping records) | A binding slot of the address space's record, slots 1 to 126 | The range is unmapped, and the TLB invalidated under the space's ASID. An address space holds at most 126 such mappings until C15 |

**The mechanism (C11).** When the kernel keeps a lasting reference from a presented capability, it derives a copy, as Copy does, and inserts it as the presented capability's child, in a slot of the binding object. The binding's state is that slot, so deleting or revoking the copy removes the binding. Where hardware state mirrors a binding, as page-table entries mirror a mapping, the copy's own encoding marks it as a binding, and its unbind step undoes that state when the copy is deleted or first made a zombie ([Derivation and revocation](#derivation-and-revocation)).

**A thread's bindings (C12).** A thread's copy of its fault endpoint, timeout endpoint or scheduling context records its role in its own encoding, so its unbind step depends only on the capability: the role names the step, and the thread is the object that holds the slot, its address rounded down to the thread's 2 KiB. C14 added the roles of thread slot 6 (the bound eventcount), thread slot 7 (the IPC buffer) and a wait-set entry; the handler's copy needs no role, since nothing unbinds it but its deletion, and the interrupt path checks the slot (C13b). A wait-set entry's copy records its set's size, so its unbind step finds the set by rounding its slot's address down. Setting an endpoint, a root CNode, an address space, an IPC buffer or a handler's eventcount again deletes the old copy first, with the deletion's budget, then copies the new one; a preemption point stops the call before anything else changes, and it is made again from its `SVC` (C14 and C13b; [The kernel lock and long operations](#the-kernel-lock-and-long-operations)). Binding a thread's eventcount, or adding a wait-set entry, refuses a slot that holds anything with "busy", so it never deletes.

Each object's size includes its slots, with slot 0 of its slot array kept as the park slot, and each mapping record's size includes its slot. C11 settled the address space's record, C12 the thread's: 2 KiB, with eight slots, and C14 the wait set's: 2^k bytes, with 2^(k−6) − 1 entries, at most 60 ([Untyped memory and kernel records](#untyped-memory-and-kernel-records); [K07](#k07-where-binding-copies-live-and-object-sizes)). C13b settled the handler's: an entry of 128 bytes in a table taken at boot, with two slots ([K07](#k07-where-binding-copies-live-and-object-sizes)).

### Sessions and badges

This section gives the mechanism behind [0049](../decisions/0049-capability-spaces-rights-and-revocation.md), rules 3 and 5.

- A badge is 64 bits. Badge 0 means unbadged, as in seL4.
- At bind, the manager makes a badged copy of its endpoint capability and keeps it. The client's copy is derived from it.
- A session may have several badges. `session_dup` makes another in the same way, and the manager's table maps each badge to its session ([0049](../decisions/0049-capability-spaces-rights-and-revocation.md), rule 5; [0066](../decisions/0066-capability-parameters-and-server-streams.md), rule 5).
- To release a badge, on `session_close` or because its session ends, the manager:
  1. revokes the copy it kept, which deletes every copy made from it, wherever it was passed, and every binding made from them;
  2. cancels the sends still queued on the endpoint under that badge, as seL4's `CancelBadgedSends` does, which is preemptible. It is invoked on the copy it kept, with all four rights, as seL4's is on the badged capability. Each canceled sender restarts its call, as in seL4, and finds its capability revoked; a fault queued under the badge is withdrawn with no result, and the thread goes on as its fault's kind allows ([Fault delivery](#fault-delivery)): a faulting instruction is re-executed, and faults again if its cause remains (C14);
  3. deletes the copy it kept.
- Only after step 3 may the badge be reused, so no message from the old session is delivered under a new one. Ending a session takes these steps for each of its badges.
- In the derivation tree, a badged copy is a child of the unbadged capability it was minted from, and the copies made from it carry its badge. A badged capability's descendants must carry its badge, so revoking a kept copy reaches exactly its badge's copies, even after another kept copy was deleted without a revoke (C11). C14 built step 2: each unit takes the first sender with the badge out of the endpoint's badge tree, so a restart finds the next ([K23](#k23-how-each-long-operation-keeps-its-progress)).
- A scheduling context's badge is set when the context is configured, and timeout and context-withdrawn faults report it ([Scheduling contexts and budgets](#scheduling-contexts-and-budgets)).

### Copying a capability table

This section gives the mechanism behind [0049](../decisions/0049-capability-spaces-rights-and-revocation.md), rule 7. The copy is an operation of the kernel interface library, built from several system calls ([0059](../decisions/0059-the-kernel-interface-library.md), rule 1).

- The library walks the source capability space. It makes CNodes of the same shape in the target, from untyped memory the caller supplies, and copies each slot as a child of the original.
- So revoking an original also reaches its copy.
- A capability that can't be derived ([Derivation and revocation](#derivation-and-revocation)) is skipped or refused. Which of the two, and what else `fork` leaves behind, such as binding credentials, is D95's ([K10](#k10-what-fork-copies)).
- The source space can change during the copy. Whether the copy is defined only for a stopped source is open ([K09](#k09-the-capability-table-copy-under-change)).
- If copying slot by slot proves too slow, a batch call can be added to the private system-call ABI ([0059](../decisions/0059-the-kernel-interface-library.md), rule 2) without changing the library's interface.

### Kernel objects and IDs

The kernel stores, checks and returns no ID ([0050](../decisions/0050-ids-for-kernel-objects.md), rule 1). A user-space server that presents a kernel object as an object mints its ID and answers its base interface ([0050](../decisions/0050-ids-for-kernel-objects.md), rule 2).

- **The server keeps the link.** It keeps a table from each ID it minted to the capability it holds for that object. A server that hands out badged capabilities, as a manager does at bind, can also key its table by badge, since the badge arrives with each message ([Sessions and badges](#sessions-and-badges)).
- **A process learns its own ID at spawn.** The spawner writes the ID into the startup block, or a mark that the process has none yet ([The startup block](#the-startup-block)). How a process named later learns its ID is open ([K67](#k67-a-process-named-after-it-starts)).
- **Threads without IDs are reached through the job.** The process's manager holds the job's capability, lists the threads in the job and its descendants with each thread's address space, and gets capabilities to them ([Job capabilities](#job-capabilities)).
- **A kernel object without an ID** is inspected through its capability and its kernel interface ([0059](../decisions/0059-the-kernel-interface-library.md), rule 1).
- **Two capabilities to one object.** seL4 has no operation that tells whether two capabilities name the same object, and ASPIS adds none, which settles [K11](#k11-telling-whether-two-capabilities-name-the-same-object). A server presents only objects it made or received through its own sessions, and keys its table by its own slot or by badge. A new operation would be a departure from seL4 that [0047](../decisions/0047-the-kernel-follows-sel4.md), rule 3 doesn't list.
- **Objects made after the entropy gate but before storage** can't take a sequence number from a durably recorded block. How they are named is a decision, not mechanism ([K12](#k12-naming-objects-made-after-the-entropy-gate-but-before-storage)).

## Threads and scheduling

### Scheduling contexts and budgets

This section gives the mechanism behind [0051](../decisions/0051-scheduling-timers-and-deadlines.md), rule 1, and [0058](../decisions/0058-jobs-and-budgets.md), rule 8.

- **Making a context.** A scheduling context is made by retyping untyped memory. It belongs to the job whose untyped memory it is made from, and counts against that job ([0058](../decisions/0058-jobs-and-budgets.md), rule 5). Making one needs no job capability.
- **Configuring a context.** A scheduling context is configured through the scheduling-control capability of one core, as with seL4's `seL4_SchedControl_ConfigureFlags`. Configuring sets:
  - the budget and the period, in microseconds;
  - the core the context is bound to;
  - the 64-bit badge that timeout and context-withdrawn faults report ([0049](../decisions/0049-capability-spaces-rights-and-revocation.md), rule 3; [Fault delivery](#fault-delivery));
  - the number of extra refills, as in seL4.
- **The share check.** The kernel refuses a configuration that would take the job's contexts on that core past the job's remaining share of that core ([0058](../decisions/0058-jobs-and-budgets.md), rule 8). The job is the context's own job, so the check needs no job capability from the caller. The check is exact ([K13](#k13-the-share-check), settled with C12):
  - A job's share of a core is a budget and a period, in microseconds, as [0058](../decisions/0058-jobs-and-budgets.md), rule 8 sets it. It is kept exactly, so a context of exactly the share fits it.
  - For each job and core, the kernel keeps the sum of budget / period over the job's contexts on that core, as a reduced fraction of two u128s, and how many contexts count in it.
  - Configuring a context releases its old budget and period, if it had any, and admits the new ones: the new sum, cross-multiplied with the share's budget and period, must be at most the share. Equality is admitted, so three contexts of 1 ms in 3 ms fit a whole core. Moving a context to another core, and deleting it, release it.
  - Budgets and periods, the share's too, are below 2^32 µs, and a sum's reduced denominator is kept at most 2^95, so every product fits in u128. A configuration whose sum would need a larger denominator is refused as too fine. That takes three or more pairwise coprime periods near an hour. Refusing is always safe for the share.
  - A release subtracts exactly. In the same rare case, the sum is kept as it was, larger than exact and so still safe, and it returns to exactly zero when the last context on that core is released.
  - A round-robin context, whose budget equals its period, counts a whole core. So it needs a whole core's share, and a job has at most one per core. Threads of one job that share a core split its share with sporadic contexts, or are passive.
  - Until C16 makes jobs, every context belongs to the root job, whose share is the whole of each core, 1 µs in every 1 µs. C16 keeps the sums in job objects, with shares carved from the parent's. The arithmetic is `crates/ksched`'s `share` module.
- **Who holds scheduling control** ([K14](#k14-who-configures-scheduling-contexts), settled with C12). Only seL4's per-core scheduling-control capabilities configure contexts; there is no per-job control. At boot the kernel puts one for each online core in the boot scheduling-control CNode, which root slot 4 names ([What the root server receives](#what-the-root-server-receives)). They copy as in seL4, each copy a child, so the root server can give the process manager copies and take them back by revoking. Whoever holds core n's control configures any context for core n, and the share check runs against the context's own job, so a runtime asks its manager to configure its contexts. What a runtime needs to make its own threads stays [K64](#k64-what-a-runtime-needs-to-make-its-own-threads), C17's.
- **The order of configure's checks** (C12). Before it changes anything, configure checks that the control's core is online, then the limits, then that the refills fit the context, then the share. A refusal changes nothing. Then the thread running on the context, if any, stops with its time charged; and the thread is put back where it belongs. The refills follow seL4 17.0.0's `invokeSchedControl_ConfigureFlags`: a context in use, configured on the same core with a runnable thread on it, keeps its head refill cut to the new budget, as `refill_update` does; any other context, one with no thread, one whose thread waits (as in a timeout fault), or one moved to another core, gets its whole new budget from now, as `refill_new` does. So a handler that lends an exhausted thread budget by reconfiguring its context lets it run as soon as it is replied to. A round-robin context's budget and period are equal in counts too.
- **Refills.** A context is refilled as a sporadic server, as in seL4 MCS: a list of refills, each an amount of budget and the count from which it may be used, whose amounts always sum to the budget. A thread runs on the head refill once its time has come. Budget it uses comes back one period after the use began. So in any window of one period, a context's thread uses at most its budget. `crates/ksched`'s `refill` module is written from seL4's design, not its code, and its host tests check that window on random runs.
  - **Size** ([K15](#k15-the-size-of-a-scheduling-context), settled with C12). As in seL4, a context's size, chosen when it is retyped, sets how many refills it can hold. Configuring sets the most it uses: two, seL4's `MIN_REFILLS`, plus the extra refills. More than it can hold is refused.
  - **Units.** Budgets and periods are configured in microseconds and enforced in counts of the virtual timer. A budget rounds down, to at least one count, and a period rounds up, so the enforced bandwidth never exceeds the configured one. The limits are 10 µs ≤ budget ≤ period ≤ one hour.
  - **Every change moves budget later, never earlier.** A new refill merges into the last one when they touch, or, when the list is full, the last one moves later to merge with it. A head smaller than the minimum budget joins the next refill. When a thread wakes, a ready head counts from then, as seL4's `refill_unblock_check` does.
  - **An overrun,** where the timer's interrupt is taken a little after the budget's end, or a system call's wait for the kernel lock ends after it (**Charging**, below), is charged to the next refills, as if used at their times, so the amounts still sum to the budget. One charge is capped at the whole budget.
  - **Round-robin** has one refill. When it runs out, it is refilled whole, and the thread goes to the back of its queue.
- **Binding.** A thread runs only while a context is bound to it, or donated to it ([Passive servers and taking a context back](#passive-servers-and-taking-a-context-back)). It runs on the core of that context ([0052](../decisions/0052-smp-bring-up-and-the-kernel-lock.md), rule 3). Binding keeps a copy of the context's capability in thread slot 5 ([Kernel bindings that hold capabilities](#kernel-bindings-that-hold-capabilities)). It is refused while the thread has a context of its own, holds a donated one, or serves a donated call, or while the context is bound to another thread. So a stranded server can be given a context only once the walk of its take-back has passed it (C12).
- **Charging** (C12), as seL4 MCS commits time. The running thread's time since its dispatch is charged to its context when it stops running and when its budget ends, which the timer is programmed for. An operation that may move a context away from the running thread, such as a call, a reply, a cancel or an unbind, charges it first and lets it go on, as seL4's `commitTime` does. Kernel time on the thread's behalf is charged to it, as in seL4, with one exception: a batch of interrupt work is charged to no context. The kernel charges the running thread before the batch and restarts its dispatch after it, and counts the batch's time per core. So one job's mass deadlines or long chains don't spend another job's budget ([0058](../decisions/0058-jobs-and-budgets.md), rule 8). A system call goes ahead only while the budget holds, with at least 5 µs left; otherwise the thread's time slice ends, and the call is made again once its refill comes, as seL4's `checkBudgetRestart` does. The check reads the count at the trap, before the entry waits for the kernel lock, and the wait is charged to the thread as kernel time on its behalf. This departs from seL4, whose SMP kernel takes its lock before it reads the time ([0047](../decisions/0047-the-kernel-follows-sel4.md), rule 3; [0051](../decisions/0051-scheduling-timers-and-deadlines.md), rule 1; C12). Checked after the wait, a thread whose waits for the lock outlast its budget, as when a host deschedules the virtual CPU that a waiting core queues behind, would end its time slice at every call and never make one. Here a call that trapped with its budget holding goes ahead, and a wait past the budget's end is an overrun. So each time its budget runs out, a thread holds its core for at most one entry past it: that entry's wait and its call, which the pending timer stops at its first preemption point. Where every core keeps running, the bounds on the lock's hold times limit the wait to the other cores' holds ([0052](../decisions/0052-smp-bring-up-and-the-kernel-lock.md), rule 2). A host that deschedules virtual CPUs can make it as long as it keeps the core ahead off its CPU, and time one charge holds beyond the whole budget is charged to no context (**An overrun**, above). Every other wait is charged to its budget, so the other contexts on its core keep their shares ([0058](../decisions/0058-jobs-and-budgets.md), rule 8). A preempted thread keeps its turn at the front of its queue. A thread whose head refill runs out, or whose system call finds less than the minimum left, ends its time slice, as seL4's `endTimeslice(true)`, whether or not its next refill is ready: so it goes to the back of its queue, or sends its timeout fault. A yield charges the rest of the head refill, as seL4 MCS's does, so the thread goes to the back of its queue or waits for its refill; a yield never raises a timeout fault, as seL4's `endTimeslice(false)` doesn't. A thread is dispatched only on a refill of at least 5 µs, half the shortest budget, as seL4 dispatches on at least its `MIN_BUDGET`.
- **When a budget runs out**, the kernel acts as seL4 17.0.0's `endTimeslice` does:
  - A round-robin context, whose budget equals its period, raises no timeout fault. Its thread goes to the back of its priority's run queue with a fresh budget.
  - For any other context, if the thread running on it has a timeout endpoint, the kernel sends a timeout fault there. The fault carries the context's badge and the time used. The thread then waits for its handler's reply, not for its refill.
  - Otherwise the thread waits for the context's next refill.
- **Timeout faults donate no context.** The kernel sends timeout faults, and context-withdrawn faults, without donating a scheduling context, as seL4's `handleTimeout` does (`sendFaultIPC(tptr, cap, false)` in 17.0.0's `src/kernel/faulthandler.c`). So the handler on a timeout endpoint always runs on its own context ([0051](../decisions/0051-scheduling-timers-and-deadlines.md), rule 3).

### Priorities and bands

This section gives the mechanism behind [0051](../decisions/0051-scheduling-timers-and-deadlines.md), rule 2.

- Priorities run from 0 to 255, and 255 is the highest. Each core keeps a run queue for each priority, and the highest-priority runnable thread on the core runs.
- Threads of equal priority take turns, as in seL4 MCS: a thread goes to the back of its queue when its budget runs out, or when it yields.
- Each thread has a maximum controlled priority, as in seL4. Setting a thread's priority, or its maximum controlled priority, names an authority thread, and the value can't exceed that thread's maximum controlled priority.
- The kernel holds no policy. The root server's boot manifest assigns priorities, and the process manager assigns them to the processes it starts.
- **Default bands.** [0051](../decisions/0051-scheduling-timers-and-deadlines.md), rule 2 fixes their order, from highest to lowest:
  1. interrupt-handling threads in drivers;
  2. pagers and the display path;
  3. system servers;
  4. applications.

  The ranges ([K16](#k16-priority-bands), settled in part with C12) are a convention for the root server's boot manifest and the process manager, which the kernel doesn't enforce: drivers' interrupt threads 192 to 255; pagers and the display path 128 to 191; system servers 64 to 127; applications 0 to 63. `crates/ksched`'s `prio::band` names them.
- **The first thread** has priority and maximum controlled priority 255, as seL4's initial thread does, so the root server can give every other thread any priority (C12; [What the root server receives](#what-the-root-server-receives)). A thread made by retype has priority 0 and maximum controlled priority 0.
- **A shared server's priority.** A shared server runs at a priority at least as high as any caller's ([0051](../decisions/0051-scheduling-timers-and-deadlines.md), rule 3). The kernel doesn't check this. Whoever starts the server sets it. So a shared server called from a higher band runs at that band's priority, outside its own band, which the convention allows: a system server such as storage, which pagers call, runs at the pagers' priority. C19's manifest sets it. How the server's starter learns the highest priority among its callers stays open, with C19 ([K16](#k16-priority-bands)).
- **Passive exceptions.** [0051](../decisions/0051-scheduling-timers-and-deadlines.md), rule 3 makes the PDP, the entropy service and the network server's client-call threads passive unless a later record says why one can't be. None does.

### Passive servers and taking a context back

This section gives the mechanism behind [0051](../decisions/0051-scheduling-timers-and-deadlines.md), rule 3, and [0054](../decisions/0054-ipc-endpoints.md), rule 6.

- **Donation.** A call to a passive server's thread, waiting to receive on an endpoint, donates the caller's scheduling context with the message, as in seL4 MCS. The reply object records the donation. The reply returns the context to the caller.
- **A chain of calls.** A passive server that calls another passive server while it runs on a donated context passes that context on. The reply objects form a chain from the caller C, through each server S1, S2, …, to the thread that now holds the context, as seL4 MCS's call stack does.
- **Callers wait in priority order** on the endpoint ([0054](../decisions/0054-ipc-endpoints.md), rule 1). How the queue is kept is in [Ordered kernel queues](#ordered-kernel-queues).
- **Taking the context back.** When a delivered call is canceled, or its deadline passes, the kernel:
  1. invalidates the caller's reply object, so the server's later reply fails with "no caller";
  2. follows the chain of reply objects from the caller to the thread that holds the context, unbinds the context there, and binds it to the caller again;
  3. ends the caller's call with "canceled" or "timed out";
  4. sends each passive server along the chain that was left without a context, from S1 to the end, a context-withdrawn fault on its timeout endpoint, carrying the withdrawn context's badge ([Fault delivery](#fault-delivery)). These faults donate no context.
- **Stranded servers' waits** ([K17](#k17-stranded-servers-waits), settled with C12). Each stranded server's own wait is canceled, and the interrupted operation returns "canceled" when the server next runs. The order is per server, as the walk reaches each:
  - at the cut, the holder loses the context, and its own wait is canceled at once;
  - then the walk goes from S1 up: at each server, its onward call to the next server ends "canceled", then, if it is still without a context and has a timeout endpoint, it gets its context-withdrawn fault;
  - so cancels and faults interleave, server by server, S1's fault first. Not every wait is canceled before the first fault goes out, since a long chain is walked in batches.

  The fault doesn't touch the server's registers, so the handler that resumes it, by lending it a context, sees "canceled" from the operation it was in. C12 built this for its own waits: an onward call, a receive, a fault send and a test build's sleep. A fault send is withdrawn, and the thread goes on as its fault's kind allows ([Fault delivery](#fault-delivery)). C14 filled in the endpoint and eventcount waits: a server queued on an endpoint, sending or calling, leaves the queue with nothing delivered; one receiving leaves the endpoint's queue and its bound eventcount's tree; one waiting on an eventcount or a wait set is unlinked from every tree. Each returns "canceled", with the delivered bit clear. A server whose fault was delivered has it end with no result, and goes on as its fault's kind allows ([Fault delivery](#fault-delivery)). C15's page wait and C16's memory request fill in theirs at the same seam (`kernel/src/sched/donation.rs`, `cancel_other`).
- **A call in the middle of a chain** (C12). A server that is itself a caller can have its onward call canceled, or timed out: it gets the context back, and the part of the stack above its call is walked. The calls below it stay live, so its own reply still returns the context to its caller.
- **Unbinding or destroying mid-chain** (C12). Unbinding a context that is out on a donated call takes it back first, as a cancel of its home thread's call. Destroying a server that serves a live donated call takes the context back for that server's caller, whose call ends "object destroyed", delivered ([K30](#k30-results-and-error-names); C14 changed C12's "canceled"); a server on a pending walk just drops out of it. Destroying a reply object that holds a live call cuts the chain there, and the call ends "object destroyed", delivered, too; one on a pending walk takes its walk step at once. Destroying the reply object of a thread waiting to receive ends its receive "object destroyed" (C14).
- **A plain send to a passive receiver** (C14) delivers the message and leaves the receiver ready with no context, as in seL4. It runs when something next gives it one.
- **A long chain.** Following a long chain is a long operation, which keeps its progress in the reply objects. When a deadline starts it, it comes from the timer interrupt, with no calling thread to restart, so it runs in bounded batches ([The kernel lock and long operations](#the-kernel-lock-and-long-operations)).
- **The cut and the walk** (C12). Taking a context back starts at once, in constant work plus one tree insert: the part of the context's stack from the caller's reply to its top is detached, the holder loses the context, and the caller holds it again. That part then becomes a walk, which goes one reply at a time from the caller's reply up, as units of the batches. `crates/ksched`'s `donation` module is the one implementation.
- **Which replies are stale** (C12). Every donating call takes a sequence number from one kernel-wide counter that never wraps. Each pending walk is a node of one kernel-wide red-black tree, keyed by its context and the sequence number of its cursor, with an interval up to the number of the detached part's top, and augmented with the largest interval end below each node. A donating reply is live iff it is pending and no interval of its context holds its number: a logarithmic query. The context is only compared, never read, so a walk needs nothing from a context destroyed meanwhile, and a new context at the same address can't be confused with it, since its numbers are all later. A reply needs no query: only the thread that holds the donated context can answer the call at the top of its stack.
- **A passive server with no timeout endpoint.** The kernel doesn't check that a passive server has one ([0051](../decisions/0051-scheduling-timers-and-deadlines.md), rule 3). A server without one that loses its context gets no fault. It doesn't run again until something gives it a context. The caller still gets its context back at once.
- **A budget that runs out mid-request.** The server thread runs on the caller's context, so the timeout fault comes from the server thread, to the server's timeout endpoint, with the caller's context's badge ([Scheduling contexts and budgets](#scheduling-contexts-and-budgets)). The handler can end the request with an error, or lend the server a budget to finish it.

### The timer and deadlines

This section gives the mechanism behind [0051](../decisions/0051-scheduling-timers-and-deadlines.md), rules 4 and 5.

- **The timer.** The kernel uses the EL1 virtual timer: the count `CNTVCT_EL0`, the compare value `CNTV_CVAL_EL0` and the control `CNTV_CTL_EL0`. The counter's frequency is `CNTFRQ_EL0`. Its interrupt is the private peripheral interrupt that the device tree's timer node, or the ACPI GTDT, gives for the virtual timer. On QEMU `virt` and on the Pi 4 that is PPI 11, INTID 27.
- **The stub at EL2.** When the stub is entered at EL2, before it drops to EL1, it writes zero to `CNTVOFF_EL2`, and sets the `CNTHCTL_EL2` controls that let EL1 read the physical counter. Those controls' bit positions depend on `HCR_EL2.E2H`, so the stub clears E2H first. M1's stub does both (`boot/stub/src/handoff.rs`), and the kernel test `virtual_count_has_no_offset` checks, in a test build booted at EL2, that the virtual count falls between two reads of the physical count. With a GICv3 system-register interface (`ID_AA64PFR0_EL1.GIC` not 0), the stub also sets `ICC_SRE_EL2.SRE` and `ICC_SRE_EL2.Enable`, then `ISB`, then reads `ICC_SRE_EL2` back and, if `SRE` took effect, clears `ICH_HCR_EL2`, so EL1 can use `ICC_*_EL1` (C13a). Without `Enable`, EL1's accesses to `ICC_SRE_EL1` trap to EL2, and the `ICH_*` registers are undefined at EL2 until `SRE` takes effect, hence the `ISB`. A higher exception level can keep `SRE` at 0, and then an `ICH_*` access traps, hence the read-back, as Linux does.
- **Finding it** (C13a). The kernel takes the device tree's `arm,armv8-timer` (or `arm,armv7-timer`) node, and the virtual timer's entry, the third, in its `interrupts`. The entry must be a PPI, and the node's interrupt parent, its own or the root's, must be the interrupt controller the kernel drives, with three cells per specifier. The parent is compared by phandle with the node the kernel found, not by address, since on the Pi 4 the GIC's `reg` is a bus address under `/soc`. The flags cell isn't used: a PPI's trigger is implementation defined, and the Pi 4's device tree says level-low, which a GIC can't express. A missing or unreadable node, or a `CNTFRQ_EL0` of 0, stops the boot: the kernel has no clock without them. C65 reads the ACPI GTDT instead.
- **The clock** is the count itself: the kernel reads it with `ISB`, then `MRS CNTVCT_EL0`, so a later read never returns an earlier count, and keeps no nanoseconds. The log ring's timestamps are the same count ([0042](../decisions/0042-log-ring-and-panic-path.md), rule 2). `CNTFRQ_EL0` is read once, at boot.
- **Arming** (C13a). Each core enables its timer once, with its interrupt unmasked (`CNTV_CTL_EL0.ENABLE` set, `IMASK` clear), and enables its PPI at its GIC interface. First it writes `CNTKCTL_EL1`, then `ISB`, since the architecture doesn't reset it and the firmware may have set it. From C12 it writes `EL0VCTEN` alone ([K19](#k19-deadline-edge-cases)): EL0 may read the virtual count, and so `CNTFRQ_EL0`, directly, as Linux's vDSO does, which gives POSIX's `CLOCK_MONOTONIC` ([POSIX compatibility](posix-compatibility.md), §4.18). EL0 can reach neither timer (`EL0VTEN`, `EL0PTEN`), read the physical count (`EL0PCTEN`), nor get the event stream (`EVNTEN`); a read of the physical count traps, a user exception. So a thread can't mask or move the kernel's deadline ([0055](../decisions/0055-interrupt-objects.md), rule 1). C13a wrote 0. Nothing is armed until a deadline is set: the compare value then holds `u64::MAX`, which the count never reaches. That is the compare register's "disarmed" value, not an encoding of "no deadline", which is 0 in the call header ([0064](../decisions/0064-the-call-header-and-wire-encoding.md), rule 5). Arming writes `CNTV_CVAL_EL0`, then `ISB`, and replaces any earlier deadline. A compare value already passed fires at once, since the timer compares "at or after". Each secondary core runs this setup as it starts, after its interrupt controller interface (C12).
- **When it fires**, the handler checks `CNTV_CTL_EL0.ISTATUS`, records the count, writes `u64::MAX` to the compare value, then `ISB`, so the level-sensitive line drops before the end of interrupt, as seL4's `ackDeadlineIRQ` does, then calls the scheduler's hook, which notes it on that core. If `ISTATUS` is clear, the line dropped late after an earlier end of interrupt, which hardware may do: the entry is counted apart, and nothing else happens.
- **Tickless.** As in seL4 MCS, the kernel has no periodic tick: the timer fires only at a compare value the kernel programs. From C12, each core programs its compare value, at the end of every kernel entry, for the earliest of: the end of the running context's budget, the next refill on that core's release queue, the earliest deadline on that core, and, while that core has batch work left, 100 µs from now ([K24](#k24-batches-of-interrupt-work)). The timer's interrupt only notes that it fired; the work is on the exit path after the end of interrupt. The arithmetic from budgets and periods, in microseconds ([0051](../decisions/0051-scheduling-timers-and-deadlines.md), rule 1), to counts is `crates/ksched`'s `time` module: every conversion is in u128, a budget rounds down and a period up.
- **Deadlines.** A deadline is an absolute 64-bit value of the virtual count. Every blocking call takes one, optionally ([0054](../decisions/0054-ipc-endpoints.md), rule 5). A thread with a deadline is queued on one core's deadline queue ([Ordered kernel queues](#ordered-kernel-queues)). The core is that of the context the thread runs on; else, while it has lent its own away in a call, its own context's; else, as for a passive server waiting to receive, the core it last ran on ([K18](#k18-which-core-keeps-a-deadline), settled with C12). The deadline stays in that core's tree until the wait ends, even if the context moves meanwhile; the kernel lock lets any core end any wait. An insert on another core marks that core to reschedule, so it reprograms its timer.
- **Expiry.** When the timer fires, the kernel ends every wait whose deadline has passed with "timed out". A call whose deadline passes after delivery ends as a canceled call does ([Passive servers and taking a context back](#passive-servers-and-taking-a-context-back)), with the result "timed out". Many deadlines can pass at one tick. Ending them is work started from an interrupt, so it runs in bounded batches ([The kernel lock and long operations](#the-kernel-lock-and-long-operations)). A take-back's cut happens inside the batch unit that ends the call, so the caller has its context back within the batches, and its walk follows in later units (C12). A deadline belongs to a system call's wait: when the wait ends, by its reply, a cancel, or a walk that leaves the thread sending a fault, the deadline leaves its tree.
- **Conversion.** The kernel interface library converts nanoseconds to counts, using `CNTFRQ_EL0`. A deadline in a message between nodes is a duration, encoded as the nanoseconds remaining ([0064](../decisions/0064-the-call-header-and-wire-encoding.md), rule 12).
- **Edge cases** ([K19](#k19-deadline-edge-cases), settled with C12). A deadline that has already passed returns "timed out" only if the call would block; a call that can complete at once completes. The kernel interface library rounds a conversion from nanoseconds up, so a deadline is never early (C17 builds it). "No deadline" is 0, as in the call header ([0064](../decisions/0064-the-call-header-and-wire-encoding.md), rule 5). EL0 reads the virtual count directly (Arming, above).

### Suspending a thread

This section gives the mechanism behind [0061](../decisions/0061-debugging.md), rule 3, which departs from seL4: seL4's `suspend` cancels the thread's IPC, and ASPIS's doesn't. Suspend and resume need the thread's capability with the write right ([0049](../decisions/0049-capability-spaces-rights-and-revocation.md), rule 2).

Suspend marks the thread suspended, apart from whatever it is blocked on.

- A thread blocked in a call stays queued or delivered. Its donated scheduling context keeps serving the call, and no context-withdrawn fault is sent. A reply that arrives is held, and the thread sees it when it resumes. Suspending the server that holds the context takes nothing back (C12).
- A wait for a page, for memory or on a word stays attached. If the page arrives, the thread is made ready to repeat its access, but doesn't run until it resumes.
- A thread suspended while running or ready simply stops being scheduled.
- Only an explicit cancel ends a wait ([IPC deadlines and cancellation](#ipc-deadlines-and-cancellation)).
- A thread running on another core is first stopped there with a remote call, then marked suspended ([Cross-core signals and TLB maintenance](#cross-core-signals-and-tlb-maintenance)).

Stopping a job suspends every thread in the job and its descendants this way, and resuming the job resumes them ([Job capabilities](#job-capabilities)).

**Deadlines and held results** ([K20](#k20-deadlines-and-replies-of-a-suspended-thread), settled with C12). A suspended thread's deadlines keep running. A wait that ends while the thread is suspended writes its result into the thread's saved registers at once, and, from C14, a message or reply into its IPC buffer too. A suspended sender's queued message can still be delivered. The thread sees the result when it resumes. "Held" is that state; nothing else is kept.

## SMP

### Starting secondary cores

This section gives the mechanism behind [0052](../decisions/0052-smp-bring-up-and-the-kernel-lock.md), rule 1.

- **The conduit.** On a device-tree platform, the `psci` node's `method` property, `hvc` or `smc`, names the conduit. On an ACPI platform, the FADT's Arm boot architecture flags do: `PSCI_COMPLIANT` and `PSCI_USE_HVC` (C65).
- **The cores.** The device tree's `cpu` nodes, or the ACPI MADT's GICC entries, give each core's MPIDR affinity. A core whose `enable-method` isn't `psci` is left off, and the kernel logs that ([0042](../decisions/0042-log-ring-and-panic-path.md), rule 1). The core the stub ran on is the boot core.
- **Starting a core.** The kernel calls `CPU_ON` with the core's affinity, the physical address of its secondary entry point, and a context ID that tells the new core its per-core data. The new core enters at EL1 with its MMU off.
- **Reset and power-off** use PSCI `SYSTEM_RESET` and `SYSTEM_OFF` ([0039](../decisions/0039-no-uefi-runtime-services.md), rule 3). C72 builds them.
- **Bringing a core up** (C12, `kernel/src/smp/start.rs`). The boot core does it once, in both flavors, before a test build's forced panic and the production build's M1 line; a test build runs the tests that need the other cores off first. For each core whose `enable-method` is `psci`:
  - It fills the core's data and its start record, in the core's slot of the per-core window, and cleans the record to the point of coherency. The record holds the boot core's `MAIR_EL1`, `TCR_EL1`, `TTBR1_EL1` and `SCTLR_EL1`, the identity map's root, the entry's upper-half address, the core's data address, the empty table's physical address, and the core's index.
  - It calls `CPU_ON` with the core's affinity, the physical address of the secondary entry, and the record's physical address as the context ID.
  - It waits at most a second of the count for the core to claim its start, then logs a failure, with PSCI's code if `CPU_ON` failed, and goes on to the next core. A core that has claimed its start is waited for until its online flag is set: its setup's own waits are bounded, and end in a panic, which the boot core's wait serves (C12). It logs "n of m cores online" at the end.
  - Then it gives each online core its scheduling control, in the scheduling-control CNode's slot for that core ([What the root server receives](#what-the-root-server-receives)). A core that didn't come up has none, and configuring a context names only online cores, so no deadline ever waits on a core with no timer.
- **The secondary entry** is position-independent code in one page of its own, which a four-table identity map, made from boot pages, maps read-only and executable at EL1, non-global under ASID 0.
  - At EL2, as under QEMU's `virtualization=on`, it first sets EL1 up as the stub does on the boot core: EL2's MMU off, EL1 AArch64, the counter with no offset (`CNTVOFF_EL2` = 0), `ICC_SRE_EL2.Enable` where there is a GICv3, no FP, SIMD or SVE traps, no stage 2. Then it drops to EL1h with DAIF masked. The sequence is the stub's, copied, so the stub's reproducible build is untouched.
  - At EL1, with the MMU off, it reads its whole record, sets the boot core's translation registers, and the identity map in `TTBR0_EL1`, turns the MMU on with the boot core's `SCTLR_EL1`, and branches to its upper-half address. There it sets `TTBR0_EL1` to the empty table with ASID 0, drops the identity map's TLB entries locally, and sets `sp` and `TPIDR_EL1` to its data, and `VBAR_EL1`.
  - Then, in Rust: first it claims its start, by compare-and-swap, before it touches anything. A core the boot core has given up on parks at once, with every interrupt masked, and never comes online, so nothing in its setup, a panic included, reaches a node that runs without it (C12). Then PAN where there is PAN; its GIC interface, so its SGIs are Group 1 and stale ones cleared; its timer; its EL0 hygiene ([Fault delivery](#fault-delivery), [K70](#k70-hardware-debug-state)); SError unmasked ([K77](#k77-when-the-kernel-unmasks-serror)). It sets its online flag, which takes no lock, since the boot core holds the kernel lock while it waits; then takes the lock, and enters its scheduler, which idles until a thread is ready on its run queue.
- **Finding PSCI** (C12). The kernel takes the device tree's node compatible with `arm,psci-1.0`, `arm,psci-0.2` or `arm,psci`, reads its `method` and `compatible`, and calls `PSCI_VERSION` through that conduit. `compatible` is a string list, as QEMU writes `"arm,psci-1.0", "arm,psci-0.2", "arm,psci"`: any `arm,psci-0.2` or `arm,psci-1.0` entry counts. The function IDs and the decoding are `crates/ksched`'s `smp::psci` module.
- **Firmware without PSCI** ([K21](#k21-firmware-without-psci), settled with C12). There is no usable PSCI when there is no `psci` node, its `method` is neither `hvc` nor `smc`, its `compatible` names only PSCI 0.1 (whose own function IDs ASPIS doesn't support), or `PSCI_VERSION` is below 0.2. Then the kernel logs a Warning, the other cores stay off, and the boot core goes on alone, as [0052](../decisions/0052-smp-bring-up-and-the-kernel-lock.md), rule 1 rules out spin tables. A reset or power-off request without PSCI writes a log record and a UART line saying it halts instead, stops the other cores, and halts. C12 finds PSCI and decides; C72 builds the reset and power-off paths.

### The kernel lock and long operations

This section gives the mechanism behind [0052](../decisions/0052-smp-bring-up-and-the-kernel-lock.md), rule 2.

- **The lock.** As in seL4, the lock is a CLH queue lock, so cores take it in the order they ask. Every system call, fault and interrupt from user mode takes it on entry and releases it on exit. The kernel runs with interrupts masked. The lock is `crates/ksched`'s `smp::clh`, and the kernel's wrapper is `kernel/src/smp/lock.rs` (C12).
  - **Who holds it.** A core holds it whenever it runs kernel code with the kernel's state in reach. The exit path releases it last of all before `ERET`, and around the idle loop's `WFI`, which takes it again before anything else. The boot core takes it in the scheduler's setup, before any other core runs, and holds it through `kernel_main` and the in-QEMU tests, releasing it only where its own scheduler returns to EL0 or idles. A test that waits for other cores runs threads through the test driver, which releases the lock that way, and checks its condition at least every millisecond. A test that must find a thread running on another core has that core check the condition too, as it returns to the thread; when it holds there, that core queues for the lock next only after the driver's next check, serving remote calls while it waits, so the check finds the thread still current. The lock is never taken twice on one core: that panics.
  - **The statics** that the kernel keeps in `BootCell`s, the log ring and the console are guarded by it: every access after boot holds it. The only lock-free paths are the panic path, SGI sends, the per-core interrupt counts, the online flags and the stop flag.
  - **An entry rechecks its thread.** The vectors save a thread's registers into its object before the entry takes the lock. While the core waits, another core may stall that thread, to change it. So after the lock is taken, the entry checks that the thread that entered is still the core's running thread. If it isn't, the entry is dropped and the thread isn't touched again, since it may be gone: the stall moved a system call's PC back to its `SVC`, so the call runs when the thread next runs; a fault is raised again as its instruction re-executes; an IRQ is still handled. An SError or FIQ is never dropped, since nothing raises it again: the entry reports it and panics before it takes the lock, while the thread is still this core's and untouched ([K77](#k77-when-the-kernel-unmasks-serror)).
- **Spinning serves requests.** A core waiting for the lock serves cross-core requests while it spins, as seL4's `clh_lock_acquire` does ([Cross-core signals and TLB maintenance](#cross-core-signals-and-tlb-maintenance)).
- **Preemption points.** At a preemption point the kernel checks whether an interrupt is pending, by reading `ISR_EL1.I` ([The kernel's interrupt controller](#the-kernels-interrupt-controller)), every so many units of work, as seL4's `preemptionPoint` does. If one is pending, the operation records its progress in the objects it works on, the kernel handles the interrupt, and the system call restarts from the start when the thread runs again, picking up the recorded progress.
  - The kernel checks every 100 units of work, seL4's default `CONFIG_MAX_NUM_WORK_UNITS_PER_PREEMPTION`, which settles [K22](#k22-preemption-granularity). A unit is one step of a deletion, one unlink, one copy, or 4 KiB of memory cleared, so a 64 KiB chunk of a reset counts 16. With C14, an unlink counted is a waiter node's, and a wake's constant bookkeeping, such as an endpoint queue or a deadline, counts in its base unit: so waking a waiter on a wait set counts as many as the nodes it unlinks, up to 60. A deletion step that ends waits counts them the same way, beyond its own unit: making a thread's or a wait set's zombie, and finishing a reply object or a scheduling context, or unbinding a thread's context, whose take-back ends the holder's wait (C14).
  - Work always comes before the check, so every call makes progress.
  - C13a added the check, `ISR_EL1.I`, which shows an IRQ the GIC signals to this core whether or not `PSTATE.I` masks it. seL4 reads `GICC_HPPIR` or `ICC_HPPIR1_EL1`; with one priority and a fixed mask the two agree while no interrupt is active. While one is active they differ: `HPPIR` shows a pending interrupt of the same priority, and `ISR_EL1.I`, gated by the running priority, doesn't. Preemption points never run inside the interrupt handler, so this doesn't matter to them. It constrains C12's batches of interrupt work ([K24](#k24-batches-of-interrupt-work)). Until C12 had threads, the kernel's run-to-end wrappers called a preempted operation again until it ended. C12 adds the restart of the system call: a call that stops at a preemption point moves the thread's PC back to its `SVC`, so it runs again with the same arguments when the thread next runs, and picks up the recorded progress; the pending interrupt is taken as the thread returns to EL0, or by the idle loop. C12 wires the restart for the operations its test trap reaches, revoke and delete, C14 for canceling a badge's sends, removing a wait-set entry, unbinding an eventcount and registering an IPC buffer, and C13b for setting and clearing a handler's eventcount, an MSI request through the ITS and setting the ITS up. Setting a thread's endpoints or address space deletes first under a budget too, ready for C17's restart; no trap call reaches it yet, and the kernel's own callers run it to the end. C17's system calls inherit the restart. Canceling has no long part to restart, since a take-back's walk runs in batches. The run-to-end wrappers stay for the kernel's own callers. C11's tests stood in for the restart before C12: they run revoke, delete and the clearing of untyped memory with a check that finds an interrupt pending after every unit, or at random, restart each until it ends, and check that it ends as a run without preemption does, nested objects from other untyped memory included.
  - **An operation that deletes a capability deletes it first** (C14). Any operation that deletes a capability on its way, such as replacing a binding or removing a wait-set entry, does the deletion before it changes anything else, with the deletion's budget, as seL4's `invokeTCB_ThreadControl` does. A preemption point in the deletion stops the call there, and the call is made again from its `SVC`. So a restart is idempotent: the deletion picks up its progress, and the rest of the operation runs once, as long as the capabilities the call names lie outside what the deletion reaches. A restart that can no longer name its thread, because the deletion deleted the copy of the thread's capability that the call named, fails with the lookup's error, as seL4's re-decode does, and the zombie stays in the thread's slot for its next configuration to resume. A deletion may destroy the CNode that holds the operation's source: setting a thread's root CNode deletes its old root, which may be the last capability to the CNode the new one was looked up in. So the operation copies a source only if its slot still holds a capability of the kind it checked, as seL4's `checkCapAt` does, and leaves the thread's slot empty otherwise; a completed deletion only empties slots, so a source it touched is empty. A restart of such an operation finds the thread's slot holding the deletion's zombie: it resumes the deletion before it checks the sources, since the deletion may already have emptied one, and then skips an empty source as the run without preemption does. The operation learns that it is a restart from its caller, never from the zombie alone: a zombie that another operation left in the slot, such as a revocation's stopped at a preemption point, doesn't spare a first attempt its checks, which come before any change, and its deletion then finishes that zombie, as any operation may. The kernel's own callers say so on every call but the first. C17's system call is to say so when the call is made again from its `SVC`, and how it learns that is still open ([K23](#k23-how-each-long-operation-keeps-its-progress)): moving the PC back records nothing, so a call made again looks like a fresh one, and a mark kept for it mustn't outlive a write of the thread's registers, a cancel or any other entry. A deletion ticks its budget after every unit, the unit that empties the slot included, but a preemption point after that unit finds the deletion done and doesn't stop it, as seL4's `finaliseSlot` takes its last preemption point before `emptySlot`: so a preempted call always leaves a zombie behind it, and no other thread can fill the slot before the call is made again. Otherwise the restart would delete whatever a `WsAdd`, a `BIND_EC` or a copy had put there meanwhile. `kcap`'s `delete::delete` does this for every deletion, the trap's delete included. The deletion may also destroy the thread itself, when its old root held the last capability to the CNode that holds the thread's last capability: the thread is then stopped for good, and nothing is copied into it, as seL4's `invokeTCB_ThreadControl` checks `sameObjectAs(tCap, slot->cap)` before it inserts. A preemption point after the thread is stopped ends the call with success, as the run without preemption ends, because a restart could no longer name the thread, but it leaves the rest of the deletion undone, since nothing resumes it. What is left no lookup can name: the old root, if it isn't finished yet, and the thread, which hold each other's last capabilities, perhaps through other CNodes, and every object that only their slots not yet cleared reach, such as the thread's old address space in its slot 2, whose ASID stays allocated. Once the deletion has handed the thread's zombie over into the thread's slot 1, the old root is finished, and only the thread is left, holding its own zombie there. Those objects stay, and threads waiting on them stay blocked, until revoking their untyped memory finishes them, as it finishes a revoke's cycle ([Derivation and revocation](#derivation-and-revocation)); the run without preemption destroys them. Only a thread that replaces its own root, held nowhere else, meets this. Whether to finish what is left as work with no caller, on the core's work list ([K24](#k24-batches-of-interrupt-work)), is still open, for C17, whose system call is the first to reach the operation ([K23](#k23-how-each-long-operation-keeps-its-progress)). Only a thread's root CNode and address space can cascade so: the other operations delete endpoints, eventcounts and frames, which have no slots. Binding a thread's eventcount and adding a wait-set entry never delete: they refuse a slot that holds anything with "busy". A handler's eventcount is replaced as an endpoint is, deleting the old copy first (C13b).
- **Long operations.** These have preemption points:

  | Operation | Record | How it keeps progress |
  |---|---|---|
  | Revoking a capability | [0049](../decisions/0049-capability-spaces-rights-and-revocation.md), rule 4 | In the tree: the descendants already deleted are gone, as seL4's `cteRevoke` |
  | Deleting an object | [0049](../decisions/0049-capability-spaces-rights-and-revocation.md), rule 4 | In the zombies and the park slots ([Derivation and revocation](#derivation-and-revocation)) |
  | Canceling the sends queued under a badge | [0049](../decisions/0049-capability-spaces-rights-and-revocation.md), rule 5 | In the endpoint's badge tree: each unit takes the first sender with the badge out. Invoked on the badged capability, with all four rights, as seL4's `cancelBadgedSends` (C14) |
  | Clearing untyped memory before it is retyped again | [0048](../decisions/0048-kernel-memory-and-address-spaces.md), rule 1 | In the untyped capability's watermark, as seL4's `resetUntypedCap` |
  | Ending a job | [0058](../decisions/0058-jobs-and-budgets.md), rule 10 | Open |
  | Stopping or resuming a job | [0058](../decisions/0058-jobs-and-budgets.md), rule 9 | Open |
  | Listing a job's threads | [0058](../decisions/0058-jobs-and-budgets.md), rule 9 | Open ([K41](#k41-listing-in-pages)) |
  | Listing an address space's mappings | [0057](../decisions/0057-memory-objects-and-the-pager-protocol.md), rule 3 | Open ([K41](#k41-listing-in-pages)) |
  | Unmapping a large range | [0057](../decisions/0057-memory-objects-and-the-pager-protocol.md), rule 3 | Open |
  | Cloning a range, which write-protects every resident shared page in every mapping of the original | [0057](../decisions/0057-memory-objects-and-the-pager-protocol.md), rule 4 | Open |
  | Breaking copy-on-write on a page mapped in many address spaces | [0057](../decisions/0057-memory-objects-and-the-pager-protocol.md), rule 4 | Open |
  | Destroying an original with its clones | [0057](../decisions/0057-memory-objects-and-the-pager-protocol.md), rule 4 | Open |
  | Evicting a range | [0057](../decisions/0057-memory-objects-and-the-pager-protocol.md), rule 8 | Open |
  | Cleaning a range, which write-protects it everywhere | [0057](../decisions/0057-memory-objects-and-the-pager-protocol.md), rule 8 | Open |
  | Decommitting a range | [0057](../decisions/0057-memory-objects-and-the-pager-protocol.md), rule 8 | Open |
  | Waking many waiters on an eventcount | [0053](../decisions/0053-eventcounts.md), rule 2 | In its waiters' tree, a woken waiter being gone, then in its pending mark on the work list ([K31](#k31-restarting-an-advance)). A waiter on a wait set costs as many units as nodes it unlinks (C14) |
  | Waking many waiters on a word | [0053](../decisions/0053-eventcounts.md), rule 6 | Open, for C15 |
  | Destroying an endpoint or an eventcount that has waiters | [0049](../decisions/0049-capability-spaces-rights-and-revocation.md), rule 4; [0052](../decisions/0052-smp-bring-up-and-the-kernel-lock.md), rule 2 | In the object's queue, behind its zombie: each step releases one waiter (C14; [Derivation and revocation](#derivation-and-revocation)) |
  | Deleting a capability inside another operation: replacing a binding, removing a wait-set entry, unbinding an eventcount, replacing or clearing a handler's eventcount | [0052](../decisions/0052-smp-bring-up-and-the-kernel-lock.md), rule 2 | The deletion's own progress: the operation deletes first, and is made again from its `SVC` (C14; the handler's, C13b). A handler's rebind also marks its entry replacing, in its state word, until the new copy is in slot 1, so a fire while it is stopped is kept for the new eventcount ([Interrupt handlers](#interrupt-handlers)) |
  | An MSI request through the ITS | [0055](../decisions/0055-interrupt-objects.md), rule 4 | In the untyped capability's watermark, as a retype's reset. The stop comes before anything is made, and the call made again checks everything afresh (C13b; [MSI and the GICv3 ITS](#msi-and-the-gicv3-its)) |
  | Setting the ITS up | [0055](../decisions/0055-interrupt-objects.md), rule 4 | In the untyped capability's watermark, as a retype's reset, and in the tables already in the interrupt table's header slots. Only the first retype's reset stops, before any table is made, and a call made again may present any piece (C13b; [K38](#k38-its-table-sizes)) |
  | Waking the word waiters of a destroyed memory object | [0053](../decisions/0053-eventcounts.md), rule 6 | Open |
  | Taking a context back along a chain of calls | [0051](../decisions/0051-scheduling-timers-and-deadlines.md), rule 3 | In the reply objects: the walk's cursor, and the kernel-wide tree of pending walks |
  | Ending the waits whose deadlines passed at one tick | [0051](../decisions/0051-scheduling-timers-and-deadlines.md), rule 5 | In the per-core deadline tree: each wait ended leaves it |
  | Releasing the refills that came due at one tick | [0051](../decisions/0051-scheduling-timers-and-deadlines.md), rule 1; [0052](../decisions/0052-smp-bring-up-and-the-kernel-lock.md), rule 2 | In the per-core release tree: each context released leaves it |

  "Open" means the operation must keep its progress in its objects, but how is still to be settled ([K23](#k23-how-each-long-operation-keeps-its-progress)).
- **Work started from an interrupt.** Some long operations have no calling thread to restart: an advance made for an interrupt ([Interrupt handlers](#interrupt-handlers)), the refills that came due at a tick, the waits whose deadlines passed at a tick, and the walk of a take-back. Each records its progress in the objects it works on. The kernel runs one bounded batch of it before it leaves the interrupt, and another batch at each later exit from the kernel on that core. The core doesn't go idle while any of it is left. A core with nothing to run and work left runs batch after batch, but gives the kernel lock up between them, as its idle loop does without the `WFI`, and handles any interrupt pending: so the lock is held for one batch at a time, other cores take it in FIFO order, and remote calls and the panic stop reach the core between batches. An eventcount with a wake still pending records that itself, so it is queued for more work at most once. The batches are settled with C12 ([K24](#k24-batches-of-interrupt-work)):
  - **A batch is 100 units,** the same 100 as between preemption checks. A unit is releasing one context, ending one wait, one step of a walk, or waking one waiter of an eventcount. A batch has no preemption check inside it: its size is the bound.
  - **A unit's cost** counts the waiter nodes it unlinks (C14): 1 for a thread's wake, and up to 60 for one that ends a wait on a wait set of 60 entries. A deadline's unit costs what ending its wait does, take-back included; a walk's step costs 1 and the onward call it ends; so no unit costs more than 61. A deletion step that ends waits counts them too, at most 62 units: destroying a reply object ends its context's holder's wait on a wait set of 60 entries, and its walk step ends the server's onward call. No step ends two waits on wait sets. An ITS device's destruction step costs up to 65 units, 1 and one for each of at most 64 events, with one bounded wait for the ITS, under its deletion's budget (C13b). The step runs under its deletion's budget, which checks after it, not in a batch. The rest of a unit's tree work is a small constant, counted in its base unit: a bound receiver leaving its endpoint's queue, a wait's deadline leaving the deadline tree, a stranded server's context-withdrawn fault being sent. A batch runs a unit only if its cost fits in what is left of the batch, so a batch never passes 100 units, and its tree operations stay within a small constant times that, each logarithmic.
  - **Each core keeps its pending work in three places:** its release tree, its deadline tree, and its work list. The work list is an intrusive list, doubly linked through the objects that have work pending, each tagged with its kind: the reply objects that are walk cursors (C12), and the eventcounts with a wake pending (C14). A walk goes on the list of the core that started it. An eventcount goes on the list of the core that first queued it, at most once, marked pending; a later advance on another core only sets the mark, and leaves it there. Each unit takes the list's first item and moves it to the back, so walks and eventcounts take the list's units in turn: concurrent walks interleave a step at a time, where C12 ran each walk to its end before the next. An eventcount leaves the list, clearing its mark, in the unit that finds no waiter left whose target the count has reached; destroying it takes it off first.
  - **No source starves another.** A batch takes one unit at a time from the sources that have work, in turn, starting from a source that moves on by one each batch. A unit that doesn't fit in what is left leaves its source idle for the rest of the batch. A batch holds more than any unit costs, so the batch's first source always runs; since the first source moves on each batch, every source with work runs at least once in every three batches, however costly the others' units, and in every batch while the units ahead of it leave room. When every unit costs 1, as all did in C12, each source that has work gets at least 33 units of every batch, however many refills come due (C14).
  - **A batch runs after the end of interrupt,** on the kernel's exit path, as C13a's constraint requires. Its time is charged to no context ([Scheduling contexts and budgets](#scheduling-contexts-and-budgets)). The exit path checks the running thread's budget before the batch and again after it, since charging the thread before the batch can use its head refill up: its slice then ends there, and it never returns to EL0 on a refill that hasn't come.
  - **While work remains,** the core's compare value is at most 100 µs ahead, so a thread that never enters the kernel can't hold the work off.
  - **Inserting into another core's** release or deadline tree marks that core to reschedule, so the coalesced SGI 1 reaches it when the lock is released, and it reprograms its timer.
  - The logic is `crates/ksched`'s `batch` and `worklist` modules.
- **The log ring and the panic path** take no lock ([0042](../decisions/0042-log-ring-and-panic-path.md), rules 3 and 7). A writer reserves its record's bytes with one atomic update of the ring's head, marks the record as being written, fills it, and commits it by writing its first word, with its length, kind, level and core, last, with release; a reader stops at a record not yet committed. Each record names the core that wrote it (rule 2). Every record but the panic path's is also written under the kernel lock, which its writer already holds, so records land in sequence order, and two cores' UART lines and console output never interleave; the kernel checks that the lock is held once the other cores have started. The panic path writes the ring after it has stopped the other cores, or waited 100 ms for them, and writes even over a record half written (rule 7).

### Ordered kernel queues

This section gives the mechanism behind the bound on ordered queues in [0052](../decisions/0052-smp-bring-up-and-the-kernel-lock.md), rule 2. The kernel keeps these queues in order:

| Queue | Order | seL4 17.0.0 |
|---|---|---|
| Each core's run queues | Priority, then arrival | Constant time: a list for each priority and a two-level bitmap |
| Each core's release queue | Time of next refill | Linear insert (`tcbReleaseEnqueue`) |
| Each endpoint's queue of senders or receivers | Priority, then arrival | Linear insert (`find_tcb_with_higher_prio`) |
| Each endpoint's queued senders, for canceling a badge's sends | Badge, then arrival | A linear scan of the queue (`cancelBadgedSends`) |
| Each core's deadline queue | Deadline | None in seL4 |
| Each eventcount's waiters | Target value | None in seL4 |
| The waiters on words in user memory | Memory object and offset, then arrival | None in seL4 |

[0052](../decisions/0052-smp-bring-up-and-the-kernel-lock.md), rule 2 requires that each inserts and removes in bounded or logarithmic time, and that an advance or a wake visits only the waiters it wakes. The run queues meet this as seL4 builds them. The others don't, in seL4's form, so ASPIS departs from seL4's code here, though not from its design. In seL4 the slow inserts run under the kernel lock with interrupts masked, so a job with many threads could slow every other insert on its core.

C12 settles the structures it needs ([K25](#k25-ordered-queue-structures), settled in part):

- **Run queues** are seL4's: a doubly linked list through the threads for each of the 256 priorities, and a two-level bitmap of the non-empty ones, in each core's per-core data.
- **Release and deadline queues** are intrusive red-black trees, one of each per core, linked through the contexts and the threads. Insert, remove and minimum are logarithmic in the worst case, with no amortized bound. A key is the count, then the object's physical address, so keys are distinct and equal counts keep a fixed order.
- **Pending take-back walks** are one kernel-wide red-black tree, augmented with the largest interval end below each node ([Passive servers and taking a context back](#passive-servers-and-taking-a-context-back)).
- **Endpoint queues** (C14) are intrusive red-black trees linked through the waiting threads, keyed by priority, highest first, then by the endpoint's arrival number, which never wraps. Queued senders are also linked in a second tree keyed by badge, then arrival. A thread whose priority changes while queued leaves both trees and rejoins them as a new arrival, as seL4's `reorderEP` does.
- **Eventcount waiters** (C14) are an intrusive red-black tree in each eventcount, keyed by target, then by the node's address, linked through a 32-byte node in the waiting thread (a direct wait, or a bound eventcount's receive) or in a wait-set entry. An advance takes the smallest target while it is reached, so it visits only the waiters it wakes.
- The tree is `crates/ksched`'s `tree` module, generic over where the links live; `crates/kipc` uses it for C14's queues. C15 may use it for the word-waiter queues, but its choice stays its own. Where the word-wait queues live is open too ([K34](#k34-where-word-wait-queues-live)).

A thread can sit on several queues at once: an endpoint queue and the deadline queue, or up to 60 eventcount queues through a wait set ([Wait sets](#wait-sets)). Each needs its own link in the thread's or the wait set's memory, since the kernel has no heap ([0048](../decisions/0048-kernel-memory-and-address-spaces.md), rule 1). Those links set part of the size of a thread and of a wait set.

### Cross-core signals and TLB maintenance

This section gives the mechanism behind [0052](../decisions/0052-smp-bring-up-and-the-kernel-lock.md), rule 4.

- **Software-generated interrupts** are the kernel's alone. It uses them:
  - to make another core reschedule, when a thread is woken there, or a thread running there is suspended, or its priority changes;
  - for remote calls, such as stopping a thread that runs on another core before the kernel changes its state, as seL4's `remoteTCBStall` does;
  - to stop every core at a panic.

  The numbers are seL4 17.0.0's, plus one for the stop, which seL4 lacks ([K26](#k26-sgi-numbers)):

  | SGI | Use | Source of the number |
  |---|---|---|
  | 0 | Remote call | seL4's `irq_remote_call_ipi` |
  | 1 | Reschedule | seL4's `irq_reschedule_ipi` |
  | 2 | Panic stop | The next free number, which is also Linux's `IPI_CPU_STOP` |

  All three are in the range Arm recommends for the non-secure world, 0 to 7; the secure world uses 8 to 15. SGIs 3 to 15 are never sent, and are disabled where the GIC allows it.
- **Sending an SGI** is one register write, with no lock and no allocation, so the panic path can use it.
  - GICv2: `DSB ISHST`, then `GICD_SGIR`, with a target list of core interface masks, all but self, or self only. Each core's mask is the low byte of its banked `GICD_ITARGETSR0`, which its interface setup records. A uniprocessor GIC has no masks (`ITARGETSR` reads as zero), and a core sends to itself by the self-only filter.
  - GICv3: `DSB ISHST`, then `ICC_SGI1R_EL1`, then `ISB`, with the target's affinity, or `IRM` for all but self. A target whose Aff0 is 16 or more needs `ICC_CTLR_EL1.RSS`.
- **A core whose interface isn't set up** may lose an SGI sent to it: a GICv3 redistributor keeps its reset groups, and drops a Group 1 SGI, until its core makes the kernel's SGIs Group 1, and a GICv2 core's mask isn't known until then. That is harmless, because such a core isn't running. Each secondary core's interface setup sets the groups and clears stale SGIs before the core is online (C12).
- **Remote calls** (C12, `kernel/src/smp/remote.rs`, with the shared state in `crates/ksched`'s `smp::remote`). Only the lock's holder sends one, so one is in flight. It names its targets, sends each SGI 0, and spins until each has served it. A target serves it where it spins for the lock: it gets there from EL0, since the SGI's entry takes the lock, from its idle loop, or right after its return to EL0. It works on the kernel's state with the lock its requester holds, lent to it while the requester waits. The SGI's handler only counts it. The operations:
  - **Stall** a thread that runs on the target, as seL4's `remoteTCBStall` does. The target charges the thread's time to its context, as when a thread stops for any reason, puts it back at the front of its run queue, and, if the thread was entering a system call, moves its PC back to the `SVC`. Every operation on a thread current on another core that changes it through its capability stalls it first: suspending, resuming, reading or writing its registers, setting its spaces, endpoints, priority or maximum controlled priority, binding or unbinding its context, configuring its context, canceling a call whose context it holds, binding or unbinding its eventcount, and registering or unregistering its IPC buffer (C14). So do taking a context it holds back in any other way, a revocation's included, and destroying it. A revocation that deletes the thread's copy of an endpoint, its bound eventcount or its IPC buffer (slots 3, 4, 6 and 7) runs that copy's unbind step without a stall: the step changes only kernel records that a thread running at EL0 never reads, and an entry spinning for the lock sees the change once it takes the lock. A later chunk whose unbind step changes what a running thread uses, such as its mappings, must stall it there.
  - **Drop an address space** that is being destroyed ([Address-space layout](#address-space-layout), "ASIDs"). The target deactivates it if its `TTBR0_EL1` holds it, and stalls its running thread if that thread lost the space.
- **Rescheduling.** Each core runs threads from its own run queues. A thread made ready on another core, above what runs there or while it idles, and an entry in another core's release or deadline tree, mark that core. The lock's release sends SGI 1 to the marked cores, once each, and a core that takes it enters the kernel, whose exit path chooses a thread and reprograms its timer.
- **A stop at a panic.** The panicking core masks every exception, writes its report to the UART, then sends SGI 2 to every core but itself, and only then writes the report to the log ring and draws it on the framebuffer ([0042](../decisions/0042-log-ring-and-panic-path.md), rule 7). The report is out first, whatever the send does. The send is one barrier and one write, worked out when the interrupt controller is set up: `GICD_SGIR` with the all-but-self filter, or `ICC_SGI1R_EL1` with `IRM` set. It needs no lock, no lookup and no result, and before the setup has finished nothing is sent. The setup's two stores are read in order: what to send is published last, with release, and read first, with acquire. On a GICv3, a core whose own `ICC_SRE_EL1.SRE` isn't set yet sends nothing, since `ICC_SGI1R_EL1` would be undefined there. Reading `ICC_SRE_EL1` needs `ICC_SRE_EL2.Enable`, which the secondary entry sets on each core entered at EL2 before the kernel runs there, as the stub does on the boot core. Each core that takes the stop ends the interrupt, masks every exception, counts itself stopped, and halts.
  - **The stop flag** (C12). Before it sends SGI 2, the panicking core sets a stop flag with release. Every spin in the kernel, the lock's, a remote call's wait and the bring-up's wait, polls it, and so does the idle loop, which takes the lock after its `WFI`. A core that sees it counts itself stopped and halts. So the stop reaches a core that waits for the lock the panicking core holds, and a requester whose target has halted doesn't wait for ever.
  - **The wait and the report** (C12). The panicking core then waits at most 100 ms of the count for every other online core to count itself stopped, and writes "stopped n of m other cores" to the UART. Only then does it write the ring and draw on the framebuffer, so the ring's writer is alone. The forced-panic run (`cargo xtask test`) checks that line with four cores, each waiting for the lock.
- **No pseudo-NMI** ([K27](#k27-stopping-a-core-that-has-interrupts-masked)). The stop reaches a core spinning for the lock, through the stop flag, a core in its idle loop, and a core in user mode at once. A core in the kernel, with interrupts masked, sees it at its next preemption point or exit, which [0052](../decisions/0052-smp-bring-up-and-the-kernel-lock.md), rule 2 bounds. GICv2 and GICv3 behave alike, and masking stays one mechanism, `PSTATE.I`. A core stuck in a masked loop, a kernel bug, doesn't stop. A pseudo-NMI on GICv3 can come later as an edit to this note, with C78 or C81.
- **TLB maintenance** uses the broadcast inner-shareable `TLBI` instructions by ASID and address, such as `TLBI VAE1IS` and `TLBI ASIDE1IS`, then `DSB ISH`, then `ISB` on the issuing core. They reach every core in the inner-shareable domain and complete before the `DSB` does, so no core needs an interrupt to flush its TLB. ASIDs are given out as [Address-space layout](#address-space-layout) says. The sequences:
  - **A new user mapping:** store the descriptor, then `DSB ISHST` and `ISB`. The `DSB` makes the entry visible to every walker, and the `ISB` makes the issuing core's later instructions use it.
  - **A new executable user mapping** first makes the frame's instructions coherent with what data stores wrote there, before the descriptor is stored. The frame may hold another job's old code, cleared since by data stores when its untyped memory was reset, or code the kernel wrote. Through the direct map, the kernel cleans each data-cache line to the point of unification (`DC CVAU`) unless `CTR_EL0.IDC` is set, then `DSB ISH`; invalidates each instruction-cache line (`IC IVAU`), or all of them (`IC IALLUIS`) for a range over 64 KiB, unless `CTR_EL0.DIC` is set; then `DSB ISH` and `ISB`. The Pi 4's Cortex-A72 sets neither bit. Its instruction cache is physically indexed, so maintenance through the direct map reaches every alias.
  - **A new table** is zeroed, and the zeroes are made visible with `DSB ISHST`, before the table is linked.
  - **Unmapping a user page or block:** store 0, `DSB ISHST`, `TLBI VAE1IS` with the address space's ASID and the address, `DSB ISH`, then `ISB`. The ASID is the number in the space's ASID word, whatever its generation, as Linux does: a space that runs on another core across a rollover keeps an old-generation word until it is next activated. A space that has never had an ASID has no TLB entries, and needs no invalidation.
  - **Changing a kernel mapping after boot:** `TLBI VAALE1IS` for a last-level entry, and `TLBI VAAE1IS` for a table entry, since `VAALE1IS` keeps cached walks. C10 changes none.
  - **A rollover, and the switch to the kernel's own tables:** `TLBI VMALLE1IS`.
  - Tables are written through cacheable mappings and walked cacheably (`TCR_EL1` IRGN and ORGN are write-back), so tables need no cache maintenance beyond the barriers. An executable user mapping does, as above.

## IPC

### Endpoint operations and messages

This section gives the mechanism behind [0054](../decisions/0054-ipc-endpoints.md), rules 1 to 4. It follows seL4 MCS where the records are silent.

- **Operations.**
  - Send: an endpoint, a message and an optional deadline.
  - Send without blocking: an endpoint and a message. It drops the message if no receiver waits.
  - Call: an endpoint, a message and an optional deadline. It returns the reply.
  - Receive: an endpoint, a reply object and an optional deadline. It returns the sender's badge and the message, or a bound eventcount's advance ([Threads bound to an eventcount](#threads-bound-to-an-eventcount)).
  - Reply: a reply object and a reply message. It doesn't block.
  - Reply and receive: a reply object and a reply message, then an endpoint and an optional deadline for the receive. It checks the endpoint, its read right, the reply object and the reply's info word before it replies, so the only failure left for the reply is "no caller", which is not reported: the receive goes on, and its result is the one returned, as in seL4 (C14).
  - Cancel badged sends: a badged endpoint capability with all four rights ([Sessions and badges](#sessions-and-badges)). One without all four is refused "missing right", and an unbadged one "invalid argument", where seL4 does nothing ([How far the kernel follows seL4](#how-far-the-kernel-follows-sel4)).
  - **Rights** (C14). Send needs the write right; call needs write, and grant or grant-reply; receive needs read. A receive must name a reply object that is free: one a call is still waiting on, or another thread is receiving with, is refused "busy", where seL4 cancels that thread's IPC ([How far the kernel follows seL4](#how-far-the-kernel-follows-sel4)).
- **The message info word** gives the message's length **in octets**, from 0 to 960, the number of capabilities and the mask of capabilities unwrapped to badges. seL4's gives the length in words; ASPIS gives octets, so every message has an exact end ([0064](../decisions/0064-the-call-header-and-wire-encoding.md), rule 2). The call header ASPIS publishes lives in the message's words, never in the info word's label.
- **Where the words travel.** A message is an octet string in memory order. Its first four words, octets 0 to 31, travel in registers, as seL4 on AArch64 passes four. The sending library loads each with a big-endian read of its eight octets, and the receiving library stores each back the same way, into the first 32 octets of its IPC buffer's message area. Words 4 and up are plain octets in the IPC buffer, which the kernel copies a word at a time without swapping or reading them ([0064](../decisions/0064-the-call-header-and-wire-encoding.md), rule 2; [Octets and words](call-language.md#octets-and-words)). The call numbers belong to the private ABI ([0059](../decisions/0059-the-kernel-interface-library.md), rule 2). The registers, the info word and the buffer are [K28](#k28-message-and-buffer-layout)'s, settled with C14.
- **Queues.** An endpoint's waiting senders, or its waiting receivers, are queued in priority order, first come first served within a priority ([0054](../decisions/0054-ipc-endpoints.md), rule 1). An endpoint queues senders or receivers, never both, as in seL4. A thread blocked in a call that has been delivered waits on the reply object, not on the endpoint. How insertion stays bounded is in [Ordered kernel queues](#ordered-kernel-queues).
- **Kernel-sent messages.** A fault, a page request or a memory request travels on the faulting thread's behalf: the thread is queued on the handler's, pager's or memory server's endpoint as a sender, so the kernel never buffers a message itself. These messages aren't part of the private ABI. They are IPC messages defined in the IDL, each with a generated grammar ([0059](../decisions/0059-the-kernel-interface-library.md), rule 2): requests on the common call header, with deadline 0 and an all-zero request ID, of the `[local]` interfaces `aspis.kernel.fault/1`, `aspis.kernel.pager/1` and `aspis.kernel.memory_request/1` ([0064](../decisions/0064-the-call-header-and-wire-encoding.md), rule 9; [Messages the kernel sends](call-language.md#messages-the-kernel-sends)). Page and memory requests are one-way. The kernel reads no reply to a fault, only the fact that one came. C14 sends faults this way; until C15 writes `aspis.kernel.fault/1` in the IDL, the kernel composes a provisional fault message ([Fault delivery](#fault-delivery)). How a server that speaks an older major of these interfaces is served is open ([K76](#k76-older-majors-of-the-interfaces-the-kernel-calls)). Their fields are in [Fault delivery](#fault-delivery), [The pager protocol](#the-pager-protocol) and [Memory requests and reclaim](#memory-requests-and-reclaim).

### IPC buffers

This section gives the mechanism behind [0054](../decisions/0054-ipc-endpoints.md), rule 3, and [0048](../decisions/0048-kernel-memory-and-address-spaces.md), rule 5.

- **Registering** takes the thread's capability with the write right, an address in the thread's address space, and the capability that backs the buffer's page, with the write right ([K29](#k29-ipc-buffer-registration-and-capabilities)). The address must be page-aligned; address 0 unregisters. Under the kernel lock, the kernel:
  1. walks the address space's tables in software, to find the mapping and its memory object, which must be the one the capability presented names;
  2. checks that the mapping is writable, and that the object is RAM, not a device memory object;
  3. checks that the object belongs to the thread's job or to an ancestor of it;
  4. fails with "not resident" unless the page is resident;
  5. if the page's frame is shared copy-on-write, gives the object a frame of its own, from the object's job, and copies the page into it; if that job has no free memory, the call fails with "no memory", and no memory request is sent;
  6. deletes the copy of an earlier buffer's capability, if there is one, with the deletion's budget (a preemption point makes the call again from its `SVC`); then pins the frame, records the buffer in the thread, and keeps a copy of the capability in thread slot 7, a binding ([Kernel bindings that hold capabilities](#kernel-bindings-that-hold-capabilities)).

  C14 builds this with frames, until C15's memory objects: the walk must find the page mapped writable at EL0 and in RAM, or the call fails with "not mapped", "missing right" or "not RAM", and a thread with no address space fails "not mapped" too; a page outside the frame presented, an address not page-aligned or outside the user half, or a frame capability at the deepest level, whose copy couldn't be made, fails with "invalid argument". A frame capability without the write right fails with "missing right", and a device frame with "not RAM". Steps 4 and 5, and the pin in the object's page tracking, wait for C15, and the job check for C16, until which every buffer is the root job's.
- **The root server's first thread** uses the buffer the kernel gave it at boot, since it belongs to no job ([What the root server receives](#what-the-root-server-receives)).
- **A pinned frame is never shared.** A clone made later copies the page into the clone at once, charged to the clone's job, and the clone call fails with "no memory" if that job has none free ([Copy-on-write clones](#copy-on-write-clones)).
- **Eviction, decommit and reclaim skip a pinned frame** until the buffer is unregistered or the thread is destroyed ([0057](../decisions/0057-memory-objects-and-the-pager-protocol.md), rule 8).
- **Unregistering** happens by an explicit call, when the thread is destroyed, and when the copy in thread slot 7 is revoked or deleted. Destroying the buffer's memory object, or ending its job, revokes that copy first, since it descends from the object's capability, so the kernel never writes to a freed or retyped frame, and keeps no list of the threads whose buffers are pages of an object (C14; [K29](#k29-ipc-buffer-registration-and-capabilities)).
- **The pin stays charged** to the buffer's memory object's job ([0058](../decisions/0058-jobs-and-budgets.md), rule 5).
- **Dirty marking.** When the kernel writes a received message into a buffer through its direct map, it marks the page dirty in its object's page tracking, so Query and Clean see the write ([Access to user memory](#access-to-user-memory)).
- **A capability for the buffer.** The thread holds a copy of the capability that backs the buffer, as seL4's `tcbBuffer` holds a frame capability ([K29](#k29-ipc-buffer-registration-and-capabilities), settled with C14).
- **Layout.** Like seL4's, the buffer holds the message's octets beyond the register words, the addresses of the capabilities to send, the badges of unwrapped capabilities, and the receive slots. ASPIS needs three receive-slot entries where seL4 has one. The first 32 octets of the message area mirror the register words, so a decoder sees one octet string. The offsets are [K28](#k28-message-and-buffer-layout)'s, settled with C14.
- **Without a buffer** (C14), a message to or from the thread is cut to its first 32 octets, the register words, and the length the receiver sees says so; it carries no capabilities. Words 4 and up travel only when both threads have buffers, as seL4 copies only its message registers without one.

### Capability transfer

This section gives the mechanism behind [0054](../decisions/0054-ipc-endpoints.md), rule 7, and [0049](../decisions/0049-capability-spaces-rights-and-revocation.md), rule 6. Only the number of receive slots departs from seL4. The rest follows seL4's `transferCaps` ([0047](../decisions/0047-the-kernel-follows-sel4.md), rules 1 and 3).

- **The sender** names up to three capability addresses in its IPC buffer. A thread with no IPC buffer neither sends nor receives capabilities, as in seL4.
- **The receiver** names up to three empty receive slots in its IPC buffer.
- **Without the grant right** on the endpoint capability used to send, no capability is transferred or unwrapped, as in seL4. A reply carries capabilities only if the reply capability has the grant right.
- **Lookup.** The kernel looks up every named capability when the message is delivered. If any of them doesn't resolve, the message is delivered with no capabilities, as in seL4's `doNormalTransfer`.
- **Transfer in order.** For each capability, in the order named:
  - If it is an endpoint capability to the endpoint the message travels through, the kernel writes its badge into the receiver's buffer and sets its bit in the unwrapped mask. It fills no slot ([0054](../decisions/0054-ipc-endpoints.md), rule 7).
  - Otherwise, if the receiver has a named receive slot left, and that slot is empty, the kernel derives the capability, as seL4's `deriveCap` does, and inserts it in that slot as a child of the sender's.
  - If no slot is left, the slot isn't empty, or the capability can't be derived, transfer stops there, as in seL4.
- **The receiver is told** how many capabilities were processed, and which of them were unwrapped, in the message info word.
- **C11** provides transfer as a step inside the kernel, tested on its own: without the grant right it reports nothing, no count, no unwrapped bits and no badges. C14 calls it from the IPC path, when the message is delivered: the receiver's receive slots are resolved as seL4's `lookupTargetSlot` resolves its one, the CNode by its address at full depth, then the index at the slot's depth ([K28](#k28-message-and-buffer-layout)). A reply unwraps nothing, since it travels through no endpoint.
- **Positions.** The receiver sees the capabilities in the order the sender named them. An unwrapped capability fills no receive slot, but keeps its position in that list, and the unwrapped mask shows it, so the IDL's capability indexes don't shift ([0066](../decisions/0066-capability-parameters-and-server-streams.md), rule 2).

### IPC deadlines and cancellation

This section gives the mechanism behind [0054](../decisions/0054-ipc-endpoints.md), rules 5 and 6.

- **Deadlines.** Each blocking operation takes an optional deadline, an absolute value of the virtual count ([The timer and deadlines](#the-timer-and-deadlines)). When the timer passes it, the kernel ends the wait with "timed out". If the wait was a call already delivered, the kernel ends it as a canceled call, and the result is "timed out".
- **Cancel** takes the thread's capability with the write right, and ends the thread's current wait with "canceled". A thread that waits on nothing is refused with "invalid argument", and nothing changes.
- **A delivered bit.** A call's "timed out", "canceled" and "object destroyed" results say whether the message had been delivered, so the caller's runtime can report the call as unreachable or indeterminate ([0054](../decisions/0054-ipc-endpoints.md), rules 5 and 6; [0065](../decisions/0065-typed-errors-and-minor-versions-on-the-wire.md), rule 8). It is bit 8 of the status in x0 ([K28](#k28-message-and-buffer-layout); [K30](#k30-results-and-error-names)).
- **A deadline already passed** (C14). A call whose deadline has passed is refused "timed out" before anything is delivered, after its other checks: a call refused for its rights, its info word or a missing context reports that error. A send or receive whose deadline has passed and that would block times out at once, and leaves the queue with nothing delivered. One that completes at once completes ([K19](#k19-deadline-edge-cases)).
- **Before delivery.** The kernel takes the thread off the endpoint's queue. The server never sees the message.
- **After delivery.** The kernel invalidates the reply object, and the caller returns at once. A later reply through that reply object fails with "no caller".
- **Taking a context back.** If the call donated the caller's scheduling context, the kernel takes it back along the chain of calls, as [Passive servers and taking a context back](#passive-servers-and-taking-a-context-back) says. Each stranded server's own wait is canceled ([K17](#k17-stranded-servers-waits)).
- **Destruction** (C14). A wait whose endpoint, reply object, or donated call's server is destroyed ends "object destroyed" ([K30](#k30-results-and-error-names)). For a call, the delivered bit says whether it had reached the server.
- **A delivered fault** that is canceled, or whose reply object is destroyed, ends with no result: the thread goes on as its fault's kind allows ([Fault delivery](#fault-delivery)), and the handler's later reply fails with "no caller" (C14; [K50](#k50-a-fault-in-flight-when-its-endpoint-is-unset)).
- **Page waits.** A thread waiting for a page isn't in a system call. Canceling it detaches it from the page's request, and it takes a page-deadline fault at once, marked canceled ([Waiting for a page](#waiting-for-a-page)).
- **Memory waits.** Canceling a thread that waits on a memory request detaches it, and it takes a memory fault at once, marked canceled ([0058](../decisions/0058-jobs-and-budgets.md), rule 6). How the request is withdrawn is open ([K51](#k51-memory-waits-on-the-fault-path)).
- **Suspending a thread** doesn't end its wait ([Suspending a thread](#suspending-a-thread)).
- **A cancel message** tells a server running on its own context to stop work. The caller's library sends it after a call returns "canceled" or "timed out" following delivery, with the non-blocking send. The kernel neither sends nor reads it ([0064](../decisions/0064-the-call-header-and-wire-encoding.md), rule 7).

## Eventcounts

### Eventcount operations

This section gives the mechanism behind [0053](../decisions/0053-eventcounts.md), rules 1 to 3 and 8.

- **The object** holds the 64-bit count, the queue of threads waiting on it with their targets, and a mark that a batched wake is still pending. It is 64 bytes (C14; [Untyped memory and kernel records](#untyped-memory-and-kernel-records)).
- **Advance** needs the write right. It adds one to the count. At 2^64 − 1 it fails with "count at maximum", and the count stays at its maximum. It then wakes every waiter whose target is at or below the count. Each woken wait returns the count. The advance returns the new count.
- **Read** needs the read right, and returns the count.
- **Wait** needs the read right, and takes a target and an optional deadline. If the count has already reached the target, it returns at once. Otherwise the thread joins the eventcount's queue until an advance reaches its target, its deadline passes, or it is canceled ([0053](../decisions/0053-eventcounts.md), rule 7).
- **Waking is bounded.** The waiters are kept ordered by target, so an advance visits only the waiters it wakes ([Ordered kernel queues](#ordered-kernel-queues)).
- **An advance from a system call** that wakes many waiters reaches preemption points. The count has already changed, so a restart must not add one again. So the call is never restarted ([K31](#k31-restarting-an-advance), settled with C14): it wakes waiters itself, each wake costing the units it unlinks, until a preemption point finds an interrupt pending; then it marks the eventcount pending, puts it on its core's work list unless it is on one already, and returns the count. The rest wake in batches, as an interrupt advance's do.
- **An advance for an interrupt** has no calling thread to restart. The count advances at once, and the kernel wakes the waiters in bounded batches, as [The kernel lock and long operations](#the-kernel-lock-and-long-operations) says. The eventcount marks a wake pending until the last batch. C14 provides the advance as a step inside the kernel, which only adds one and queues the eventcount; C13b calls it from the interrupt path ([Interrupt handlers](#interrupt-handlers); [K24](#k24-batches-of-interrupt-work)).
- **No wake is lost.** Each work-list unit reads the count afresh, so one pending mark covers every advance made since it was set, and a new waiter never joins with its target reached, since its wait returns at once. So no waiter whose target an advance reached stays queued once the mark clears (C14).
- **Destroying an eventcount** wakes its waiters, one per step of its zombie ([Derivation and revocation](#derivation-and-revocation)). A waiter whose target the count has reached gets the count, as a wake; the others get "object destroyed" ([K30](#k30-results-and-error-names), settled with C14). The eventcount leaves any work list before its memory is freed.

### Wait sets

This section gives the mechanism behind [0053](../decisions/0053-eventcounts.md), rule 4.

- **The object** holds up to 60 entries, its number chosen when it is made ([K33](#k33-wait-set-size)): 2^k bytes, k from 7 to 12, hold 1, 3, 7, 15, 31 or 60. Each entry has:
  - a slot with a copy of the eventcount's capability ([Kernel bindings that hold capabilities](#kernel-bindings-that-hold-capabilities));
  - the target;
  - the queue link that puts the waiting thread on that eventcount's queue, since the kernel has no heap.
- **Add** takes the wait set, an entry index, an eventcount capability with the read right and a target. The entry must be empty: an entry that holds anything is refused "busy", so adding never deletes. **Remove** takes the wait set and an entry index, and deletes the entry's copy with the deletion's budget, made again from its `SVC` at a preemption point; removing an empty entry succeeds and does nothing, so a restart ends as one that ran through. Both need the write right on the wait set, and waiting needs the read right ([K32](#k32-rights-on-wait-sets), settled with C14).
- **Wait** takes the wait set's capability and an optional deadline, and nothing else, so no list has to fit in the message words. The kernel links the thread onto each entry's eventcount queue. When any entry's eventcount reaches its target, the kernel unlinks the thread from every queue and returns a 64-bit mask of the entries that have reached their targets. If any entry already has, the wait returns at once.
- **One wait at a time.** A wait on a set that is already serving a wait fails at once.
- **Cost.** Linking and unlinking touch at most 60 queues, which bounds the work of one wait.
- **A wait set with no entries** returns an empty mask at once.
- **Changing a set during a wait** ([K08](#k08-removing-a-binding-in-use), settled with C14). Removing an entry, or deleting its copy by a revocation, unlinks it, and the wait goes on on the other entries; removing the last linked entry ends the wait at once with an empty mask. Adding an entry links it, and ends the wait at once if its target is already reached.
- **Destroying a wait set** ends a wait on it with "object destroyed" ([K30](#k30-results-and-error-names)), and its entries leave their eventcounts' queues ([Derivation and revocation](#derivation-and-revocation)). Destroying an entry's eventcount can't happen while the entry holds its copy.

### Threads bound to an eventcount

This section gives the mechanism behind [0053](../decisions/0053-eventcounts.md), rule 5.

- The thread holds the bound eventcount's capability in its slot 6, a binding, and the value of that eventcount it last saw (C14). Binding needs the thread's capability with the write right and the eventcount's with the read right, and refuses a thread whose slot 6 holds anything with "busy".
- Binding sets the last-seen value to the count at that moment. Each receive that reports an advance sets it to the count the receive returns.
- While the thread is blocked in a receive on an endpoint, it also waits on the bound eventcount, with a target one above its last-seen value. At the count's maximum no advance can come, so it doesn't wait on it (C14).
- **A receive reports an advance** with the info word's advance bit set, length 0 and label 0, and the count in x6 ([K28](#k28-message-and-buffer-layout)). A message delivered to the receiver first takes it off the eventcount's queue.
- When the receive starts, if the count is already above the last-seen value, the receive reports the advance at once, even if a message is also queued. The message stays queued for the next receive. This matches seL4's order for a bound notification.
- Only a receive on an endpoint, including the receive half of reply and receive, is affected. Eventcount waits, set waits and word waits are unchanged. A direct read of or wait on the bound eventcount doesn't change the last-seen value.
- A thread unbinds by an explicit call, or when the slot's copy is revoked or deleted. The explicit call deletes the copy with the deletion's budget, and is made again from its `SVC` at a preemption point. A receive in progress then goes on, on the endpoint alone.
- **A passive receiver** (C14). A receive by a thread that holds no scheduling context neither waits on its bound eventcount nor reports its advances: woken, it would have no context to run on, and its clients would wait for nothing. Its last-seen value stays, so an advance is reported at its first receive made while it holds a context, or as soon as a context is bound to it while it receives. An advance that reaches a receiver that has lost its context since its receive began only takes it off the eventcount's queue. A passive server that must hear advances keeps a context of its own, as an seL4 MCS server needs a scheduling context on its notification. This departs from seL4 ([How far the kernel follows seL4](#how-far-the-kernel-follows-sel4)).

### Word waits

This section gives the mechanism behind [0053](../decisions/0053-eventcounts.md), rule 6.

- **Wait** takes the word's address, its size (32 or 64 bits), the expected value and an optional deadline. The steps are:
  1. Check that the address is aligned to the size.
  2. Walk the calling thread's address space's tables in software, to find the mapping, its memory object and the word's offset in it.
  3. Refuse a word in a device memory object at once, so the kernel never reads MMIO.
  4. If the page isn't resident, fail at once with "not resident" ([Access to user memory](#access-to-user-memory)).
  5. Read the word through the direct map. If it differs from the expected value, return at once.
  6. Otherwise queue the thread under the key (memory object, offset), with its deadline.
- Steps 2 to 6 run under the kernel lock, so a wake can't slip between the read and the queueing.
- **Wake** takes the word's address and a count. It resolves the key from the mapping alone, so it doesn't need the page to be resident. It wakes up to that many waiters on the key, and returns how many it woke. Waking many is a long operation with preemption points.
- **The key is the mapping's own object.** A clone is a separate object from its original, so a word in a private mapping is private to that mapping. A shared object's word is shared by every process that maps it on the node.
- **The page can move.** Eviction, supply, copy-on-write and decommit change the frame, not the key, so waiters stay queued.
- **Destroying the memory object** wakes every thread waiting on a word in it. What they return is open ([K30](#k30-results-and-error-names)).
- Where the queues for each key live is open ([K34](#k34-where-word-wait-queues-live)). The error names are open ([K30](#k30-results-and-error-names)).

## Interrupts

### The kernel's interrupt controller

This section gives the mechanism behind [0007](../decisions/0007-initial-hardware-targets.md), rules 1 and 2 and Consequences: the kernel drives the GICv2 (the Pi 4's GIC-400) and the GICv3, and keeps every frame of it ([0055](../decisions/0055-interrupt-objects.md), rule 1). C13a built it, in `kernel/src/irq`, with the pure parts in the `kirq` crate, tested on the host. Register choices follow Linux's GIC drivers, and policy follows seL4 17.0.0.

- **Finding it.** The device tree's interrupt-controller node names the version by `compatible`: `arm,cortex-a15-gic` and `arm,gic-400` are a GICv2, and `arm,gic-v3` a GICv3, or a GICv4, which the kernel drives as a GICv3. C65 reads the ACPI MADT instead.
  - **GICv2 `reg`:** the distributor, then the CPU interface. The virtualization frames after them (`GICH`, `GICV`) are never mapped.
  - **GICv3 `reg`:** the distributor, then the redistributor regions, as many as `#redistributor-regions` says (1 if it is absent). The frames after them (`GICC`, `GICH`, `GICV`) are never mapped. `redistributor-stride` is read if present.
  - The kernel maps the distributor and the CPU interface, or the distributor and every redistributor region, whole, as Device-nGnRE in the device window, read-write and never executable ([Address-space layout](#address-space-layout)). Every frame of the node and of its children stays out of device untyped memory, mapped or not ([Boot memory](#boot-memory)). C13b maps every enabled GICv2m frame and ITS, the children of the node, as Device-nGnRE in the device window, whether it uses them or not: it uses those marked `msi-controller`, and of the ITSes only the first of those. Every such ITS is quiesced at boot, before the seal, and every unused GICv2m frame's SPIs are reserved ([MSI and the GICv3 ITS](#msi-and-the-gicv3-its)). A child whose `status` is disabled is withheld from device untyped memory like the others, but never mapped, quiesced or read, as Linux skips it: its block may be absent, powered off or unclocked, and touching it could stop the boot or take an external abort. The boot log names it. An enabled child too small for its registers, not 4 KiB aligned, or past the four MSI frames the kernel records (`kirq::layout::MAX_MSI_FRAMES`) stops the boot, naming its address, since the kernel could neither quiesce it nor reserve its SPIs.
  - A node the kernel can't read stops the boot: too few `reg` entries, a bad `#redistributor-regions` or `redistributor-stride`, or a frame too small for its registers.
- **Checking it.** For a GICv3, the boot stops unless `GICD_PIDR2`'s architecture revision is 3 or 4 and the CPU has the GIC system registers (`ID_AA64PFR0_EL1.GIC` not 0). On a GICv2, `GICD_PIDR2` is implementation defined, and a CPU may have the system registers while wired to a GIC-400, so neither stops the boot. The kernel logs a GICv2 revision other than 1 or 2.
- **The cores.** The kernel reads each child of `/cpus` whose `device_type` is `cpu` and whose `status` is absent or "okay", and takes its affinity from `reg`. Its table holds up to 8 cores, enough for QEMU's test matrix and the Pi 4. More stop the boot. The boot core is the one whose affinity is `MPIDR_EL1`'s. Each core's per-core data is by its index here, and the kernel maps a per-core slot for each before the seal (C12).
- **Redistributors** (GICv3). Each core's redistributor is found by Arm's walk, as Linux's `gic_iterate_rdists` does. In each region, from its base, the kernel checks that `GICR_PIDR2`'s revision is 3 or 4, reads `GICR_TYPER` and compares its affinity, stops at `GICR_TYPER.Last`, and steps by `redistributor-stride`, else by 128 KiB, or 256 KiB with `GICR_TYPER.VLPIS`. A frame that isn't a redistributor, or doesn't fit, ends the region. A core with no redistributor stops the boot.
- **Groups.**
  - GICv2: the kernel enables the distributor and the CPU interface through bit 0 of `GICD_CTLR` and `GICC_CTLR`, in whatever view it has, as Linux does. With the Security Extensions (`GICD_TYPER.SecurityExtn`), as on the Pi 4, the kernel has the non-secure view: `GICD_IGROUPR` is RAZ/WI, the firmware must have made the kernel's interrupts Group 1, and bit 0 enables Group 1. Without them, as on QEMU with `secure=off`, the kernel writes `GICD_IGROUPR` itself, making every SGI, PPI and SPI Group 0, so nothing depends on the firmware's groups. Bit 0 then enables Group 0, which is signaled as IRQ because `FIQEn` stays clear.
  - GICv3: every SGI, PPI and SPI is Group 1. `GICD_CTLR` is set to `ARE_NS`, `EnableGrp1A` and bit 0, bits 4, 1 and 0, as Linux writes it for both security views. Bit 1 enables Group 1 in either view. Bit 0 is `EnableGrp0` where `GICD_CTLR.DS` is 1, as on QEMU with `secure=off`, and RES0 in the non-secure view of a GIC with two security states, once affinity routing is on. The CPU interface sets `ICC_IGRPEN1_EL1`.
- **FIQ is never used.** `PSTATE.F` stays set, and the FIQ vectors panic. SError stays masked too. When to unmask it is open ([K77](#k77-when-the-kernel-unmasks-serror)).
- **Priorities.** Every interrupt has one priority, `0xA0`, and the priority mask is `0xF0`, Linux's defaults. The binary point is written 0, which an interface may raise to its minimum. The kernel never nests interrupts, so none needs a priority above another.
- **EOI mode 0.** Writing `GICC_EOIR` or `ICC_EOIR1_EL1` both drops the priority and deactivates, so `DIR` is never used. C13b masks a level-triggered interrupt by disabling it ([Interrupt handlers](#interrupt-handlers)), which needs no split.
- **The distributor** is set up once, by the boot core.
  - GICv2: `GICD_CTLR` = 0; then every SPI disabled, not pending, not active, at priority `0xA0`, level-triggered, Group 0 without the Security Extensions, and targeted at the boot core's interface (on a uniprocessor GIC, `ITARGETSR` is read-only); then `GICD_CTLR` = 1.
  - GICv3, in Linux's order, since `GICD_IROUTER` is RES0 until affinity routing is on: `GICD_CTLR` = 0, and wait for `RWP`; every SPI Group 1, disabled, not pending, not active, at priority `0xA0` and level-triggered, and every extended SPI (GICv3.1, `GICD_TYPER.ESPI`) disabled, not pending and not active, as Linux's `gic_dist_init` does, and wait for `RWP`; `GICD_CTLR` as above, and wait for `RWP`; then each SPI's `GICD_IROUTER` names the boot core, with `Interrupt_Routing_Mode` clear. If affinity routing won't enable, the boot stops.
  - C13b sets each handler's trigger, and reads it back, and its target core, read back on a GICv2 (`GICD_ITARGETSR`); on a GICv3 `GICD_IROUTER` is written ([Interrupt handlers](#interrupt-handlers)). A wait for `RWP` after boot that runs out is logged once as an Error, naming the bit, and the operation goes on: a handler's disable, and an unclaimed interrupt's; at boot C13a's rule stands.
- **Each core's interface** is set up on that core: the boot core's at boot, and each secondary core's as it starts, before it is online (C12). The interrupt counts are kept per core.
  - GICv2: record the core's interface mask from `GICD_ITARGETSR0`; without the Security Extensions, make every SGI and PPI Group 0; disable every PPI, and SGIs 3 to 15 where the GIC allows; clear pending PPIs and SGIs, and active ones; set priorities and the priority mask; clear the active priorities, `GICC_APR0` to `3` and `GICC_NSAPR0` to `3`; write `GICC_CTLR` = 1; enable SGIs 0 to 2.
  - GICv3: wake the redistributor (clear `GICR_WAKER.ProcessorSleep`, then wait for `ChildrenAsleep` to clear); make every SGI and PPI Group 1, disabled, not pending and not active, and every extended PPI (GICv3.1, `GICR_TYPER.PPInum`) disabled, not pending and not active, and wait for `GICR_CTLR.RWP`; if `GICR_CTLR.EnableLPIs` is set, clear it and wait for `RWP` again, logging a notice if it stays set, since whether it can be cleared is implementation defined (a second check: the boot cleared it at every redistributor before the seal, [The ITS at boot](#msi-and-the-gicv3-its)); where the kernel took LPIs, program `GICR_PROPBASER` and `GICR_PENDBASER` and set `GICR_CTLR.EnableLPIs` (C13b; [MSI and the GICv3 ITS](#msi-and-the-gicv3-its)); set priorities; set `ICC_SRE_EL1.SRE` and check that it reads back; set `ICC_PMR_EL1`, `ICC_BPR1_EL1`, and `ICC_CTLR_EL1` with `EOImode` clear; clear the active priorities, `ICC_AP1R<n>_EL1` for each `n` that `ICC_CTLR_EL1.PRIbits` implies; set `ICC_IGRPEN1_EL1`; enable SGIs 0 to 2.
  - EL1 can set `ICC_SRE_EL1.SRE` only once EL2 has set `ICC_SRE_EL2.Enable`: the stub does it when it is entered at EL2 ([The timer and deadlines](#the-timer-and-deadlines)), and otherwise the firmware or the hypervisor must have.
  - Clearing the active priorities is for a hand-over in which the firmware acknowledged an interrupt without ending it: the running priority would then block every kernel interrupt. Linux clears them for the same reason.
  - The virtual timer's setup enables its PPI. Every other PPI stays disabled.
- **Bounded waits.** Each wait for `RWP` or `ChildrenAsleep` is a spin with a fixed bound, 2^20 reads, and the boot stops, naming the bit, if it runs out. Like the wait for the ITS ([K39](#k39-waiting-for-the-its)), these are waits on the kernel's own hardware.
- **Taking an interrupt.** The kernel runs with IRQs masked ([0052](../decisions/0052-smp-bring-up-and-the-kernel-lock.md), rule 2). At EL1 it takes them only inside two assembly windows: one unmasks, synchronizes (`ISB`, so a pending IRQ is taken) and masks again; the other, for tests, first waits with `WFI`, which wakes for an interrupt even while it is masked, so no wake-up is lost. C12's idle loop takes no IRQ at EL1: it waits with `WFI` with IRQs masked, takes the lock, then handles each pending interrupt while `ISR_EL1.I` shows one. The windows are `asm!` with `clobber_abi("C")`, and without `nostack`, `nomem`, `readonly` or `pure`, so the compiler treats every caller-saved register (x0 to x17, x30, and all of v0 to v31) and all memory as changed by the handler. The IRQ vector saves x0 to x30, `ELR_EL1` and `SPSR_EL1`, and runs Rust, which keeps the callee-saved registers. So the IRQ path saves no FP or SIMD state, though kernel code may use them. No Rust runs with IRQs unmasked at EL1. A guard that masks IRQs and restores `DAIF` when dropped serves code that runs in both kinds of path. It enforces that rule: it panics if it finds IRQs unmasked, and its restore never unmasks them.
- **One interrupt per entry**, as seL4's `getActiveIRQ`. The handler acknowledges (`GICC_IAR`, kept whole, since bits 12:10 name an SGI's sender, then `DMB ISH`; or `ICC_IAR1_EL1`, then `DSB SY`), acts, then ends the interrupt with the same value (`GICC_EOIR`; or `ICC_EOIR1_EL1`, then `ISB`). If more are pending, the IRQ is taken again after the exception returns. The barrier after the acknowledge orders it before the handler's memory reads, so the handler of an SGI sees what its sender wrote before the sender's `DSB ISHST`. Linux's GIC drivers do the same: `smp_rmb` after `GICC_IAR` for an SGI, and `DSB SY` after `ICC_IAR1_EL1`.

  | INTID | Action |
  |---|---|
  | 1020 to 1023 | Spurious: nothing was acknowledged, so no end of interrupt. It is counted |
  | SGI 0, remote call | Counted. The core serves the request where it spins for the kernel lock, which the SGI's entry takes (C12) |
  | SGI 1, reschedule | Counted, and the core's reschedule flag set. The exit path that follows chooses a thread and reprograms the timer (C12) |
  | SGI 2, stop | Ended, then the core masks every exception, counts itself stopped, and halts ([Cross-core signals and TLB maintenance](#cross-core-signals-and-tlb-maintenance)) |
  | The virtual timer's PPI | Disarmed before the end of interrupt; see [The timer and deadlines](#the-timer-and-deadlines) |
  | Anything else below the distributor's lines | Unclaimed: disabled at the GIC, logged once per INTID, and ended, as seL4 masks an interrupt with no bound notification. An SPI with a live, dying or dead handler takes the handler's path instead ([Interrupt handlers](#interrupt-handlers)) |
  | One of the LPIs the kernel took (C13b) | Its handler's path. One with no handler has its property byte disabled, as every free LPI's is, and the first is logged ([MSI and the GICv3 ITS](#msi-and-the-gicv3-its)) |
  | Any other INTID: an extended PPI or SPI, or an LPI beyond those the kernel took at boot | Counted, the first one logged, and ended. The kernel disabled these at setup and enables none, so the per-line enable registers, which don't cover them, are never written for one. The end of interrupt still drops the priority |
- **The pending check** at preemption points reads `ISR_EL1.I`, which shows an IRQ that the GIC signals to this core, past its priority mask and running priority, whether `PSTATE.I` masks it or not. It works alike on GICv2 and GICv3, needs no MMIO, and is the virtual IRQ under a hypervisor. seL4 reads `GICC_HPPIR` or `ICC_HPPIR1_EL1`. With one priority and a fixed mask the two agree while no interrupt is active, so this departs from seL4's code, not its design. While one is active they differ: the check doesn't show an interrupt of the same priority before the active one's end, and `HPPIR` does. Preemption points never run inside the interrupt handler, so they see what seL4's would. Batches of interrupt work that rely on preemption points must run after the end of interrupt ([K24](#k24-batches-of-interrupt-work)).

### Interrupt handlers

This section gives the mechanism behind [0055](../decisions/0055-interrupt-objects.md), rules 1 to 3. Where it says nothing, the kernel does what seL4 17.0.0 does with IRQ control and IRQ handler capabilities. C13b built it, in `kernel/src/irq`, with each entry's state machine and the reserved interrupts in `kirq::handler`, tested on the host.

- **Interrupt control.** The root server holds the interrupt control capability from boot, in root slot 6, a root of the tree ([What the root server receives](#what-the-root-server-receives)). It doesn't copy, as seL4's `deriveCap` refuses it, but it can be moved. From it, a holder makes a handler capability for one shared peripheral interrupt (INTID 32 to 1019, below the distributor's lines), naming its trigger mode, level or edge, and the core it targets, as with seL4's `seL4_IRQControl_GetTriggerCore`. The core must be in the core table and have started, and it can't change ([K36](#k36-interrupt-targets)). Making a second handler for an interrupt that has one, or one still being deleted, fails "busy". MSI handlers are made as in [MSI and the GICv3 ITS](#msi-and-the-gicv3-its).
- **Reserved interrupts.** The kernel makes no handler, and fails "invalid argument", for a software-generated interrupt, for any private peripheral interrupt (the virtual timer's among them), for an INTID at or past the distributor's lines, for an SPI that a GICv2m frame reserves for MSIs, or for the SPI of the UART the kernel drives, from entry 0 of its node's `interrupts`, which stays out of device untyped memory too. That UART is the enabled PL011 that `/chosen`'s `stdout-path` names, by path or alias, with any options after a ':' dropped, else the first enabled PL011 in the tree. The UART's SPI is reserved when its `interrupt-parent`, its own or the root's, is the GIC and the specifier decodes, in the 3-cell form or the GICv3's 4-cell one; otherwise, as with `interrupts-extended`, the boot log says it isn't reserved.
- **Per-interrupt state** is the interrupt table, which the kernel takes from boot memory before the seal, as seL4 takes its interrupt state table and its interrupt CNode ([Boot memory](#boot-memory)). After its header pages, it holds an entry of 128 bytes, aligned to its size, for every SPI below the lines, then for every LPI the kernel took ([K37](#k37-the-number-of-lpis)). An entry is the handler ([K07](#k07-where-binding-copies-live-and-object-sizes)):

  | Offset | Contents |
  |---|---|
  | 0x00 | Slot 0, the park slot that deletion uses |
  | 0x20 | Slot 1, a plain copy of the bound eventcount |
  | 0x40 | The state word: free, live, dying or dead; its kind (an SPI, an SPI a GICv2m frame reserves, or an LPI); edge-triggered, as the hardware took it; masked until an acknowledge; its target core; its device's object gone; what it has logged once; replacing, while a rebind deletes the old eventcount's copy; and a fire recorded while replacing |
  | 0x48 | An LPI's ITS device object, as a physical address |
  | 0x50 | An LPI's event ID and device ID |
  | 0x58 to 0x7f | Kept for later chunks (C20, C63) |

  A handler capability names its entry. Its last capability becomes a zombie with two slots, as an object's with slots does ([Derivation and revocation](#derivation-and-revocation)). On QEMU `virt` the table is 256 entries and a one-page header, 36 KiB, with a GICv2; with a GICv3 and its ITS, 8448 entries and a three-page header, 1068 KiB. The boot log reports its size.
- **Making a handler** checks everything first, then disables the SPI and clears its pending state. It writes the trigger in `GICD_ICFGR` and reads it back, and routes the SPI to its core: `GICD_ITARGETSR`, read back, on a GICv2 (skipped on a uniprocessor GIC, where it is read-only), or `GICD_IROUTER` on a GICv3. Linux's `gic_configure_irq` reads the trigger back too, since some SPIs' trigger is fixed. The `GICD_ITARGETSR` byte must read back exactly the core's interface, since an extra one would deliver the SPI to another core too ([K36](#k36-interrupt-targets)). A readback that differs puts both back and fails "invalid argument"; the test build can make either differ, and a GICv2m request's route or handler fail part way through its block, so the in-QEMU tests show each undoing. The entry then becomes live, with the trigger the hardware took, the handler capability goes into the destination as a child of interrupt control, and the SPI is enabled, as seL4's `setIRQState(IRQSignal)` unmasks it.
- **Binding.** A handler is bound to an eventcount through a capability to it with the write right ([0049](../decisions/0049-capability-spaces-rights-and-revocation.md), rule 2). As in seL4, the handler keeps a copy of that capability in slot 1, as a child of the one presented, so revoking the driver's capability unbinds the handler ([Kernel bindings that hold capabilities](#kernel-bindings-that-hold-capabilities)). The copy is plain, with no binding role: nothing points back from the eventcount to the handler, so removing the copy needs no unbind step, and the interrupt path checks that slot 1 holds an eventcount. Binding again replaces the eventcount. The entry is marked replacing in its state word, then the old copy is deleted, with the deletion's budget, and a preemption point makes the call again from its `SVC`, as setting a thread's endpoint does ([K23](#k23-how-each-long-operation-keeps-its-progress)). The mark stays until the new copy is in slot 1. While the call is stopped, slot 1 holds the old eventcount's queue zombie, since the copy was its last capability, or nothing, once another operation has finished that zombie: any operation may step any zombie, and a revocation of the old eventcount's untyped memory reaches the one in slot 1 through the tree. Either way, a fire while the entry is replacing is recorded in the state word, not taken as unbound. An edge-triggered interrupt or MSI isn't masked. A level-triggered one is masked until the driver acknowledges, as after any bound fire, since it would fire again at once. When the rebind ends, the kernel advances the new eventcount once for the fires it recorded, however many came. So a stopped rebind never masks an edge-triggered interrupt or MSI, and a fire during it reaches the new eventcount. A rebind is abandoned only when its handler is cleared, deleted or made dead. A clear is an explicit unbind, so it abandons a rebind under way whoever started it, one stopped on another thread included; that rebind, made again, binds with nothing recorded. A refused rebind call never abandons one, from whichever holder of the handler it comes, and whether the handler's checks refuse it (a source without the write right, of another kind or at the tree's greatest depth) or the system call's lookups do (a source or handler capability that is gone). The kernel can't tell a refused restart of the stopped call from another holder's call ([K23](#k23-how-each-long-operation-keeps-its-progress)), and abandoning on another holder's refusal would mask the stopped rebind's edge interrupt again. An abandoned rebind's record is dropped, as an unbound handler's fire is. A clear logs that once, with the unbound fire's log-once bit, and the handler's next fire takes the unbound path; a deletion or a dead handler drops it with no log, since that handler can't be bound again. A rebind whose call is never made again, or is refused when it is, as when its thread is deleted or its source is gone, leaves the mark until the handler's next bind that succeeds, whoever makes it, or its next clear or deletion. Meanwhile fires are recorded for that bind, and an edge-triggered interrupt or MSI isn't masked, though no eventcount is bound. Binding doesn't unmask: an interrupt that fired while the handler was unbound stays masked until the driver acknowledges. Clearing the handler, as seL4's `IRQHandler_Clear`, deletes the copy in the same way, with no mark. While a clear, or a revocation of the driver's capability, is stopped with slot 1 holding the old eventcount's queue zombie, a fire is taken as bound, with nothing to advance, as if it came just before the call, when it would have advanced an eventcount no capability can see.
- **When the interrupt fires** (`irq::handle`, under the kernel lock, which every caller holds), the kernel acknowledges it at the GIC, then, for a live handler:
  1. if the handler is already marked masked, masks it again and ends it, with no advance and no log: a GICv2's disable takes effect some time after the write, so this is the same fire seen twice;
  2. if a rebind is replacing its eventcount, records the fire for the new one, and ends it with no advance and no log, whatever slot 1 holds; a level-triggered one is masked and marked masked first (Binding, above);
  3. if it is level-triggered and bound, masks it before the end of interrupt, and marks it masked until the driver acknowledges;
  4. if it is bound, advances the eventcount by one through C14's advance for an interrupt: the count goes up at once, and the waiters wake in bounded batches on the core that took the interrupt, after the end of interrupt ([K24](#k24-batches-of-interrupt-work)). A count at its maximum is logged once and changes nothing ([0053](../decisions/0053-eventcounts.md), rule 3). A queue zombie in slot 1, left by a clear or a revocation stopped at a preemption point, is bound with nothing to advance (Binding, above);
  5. if it is unbound, masks it and marks it, whatever its trigger, and logs it once, as seL4 masks an interrupt with no bound notification.

  A bound edge-triggered SPI or MSI is never masked, so each edge or message advances the count, and neither is one being rebound. A fire on a dying or dead handler is masked, and logged once. An SPI with no handler goes the unclaimed way ([The kernel's interrupt controller](#the-kernels-interrupt-controller)). Each core counts the interrupts its handlers took.
- **Acknowledging** through the handler unmasks an interrupt the kernel masked: a level-triggered one after each fire, and any one that fired while unbound. A bound edge-triggered interrupt or MSI is never masked, so acknowledging it does nothing. After an ITS failure, acknowledging an LPI handler fails "unavailable" ([K39](#k39-waiting-for-the-its)). A dead or dying handler's fails "object destroyed".
- **Deleting the last handler capability** masks the interrupt first, as its zombie is made. The zombie's slot 1 is then cleared by the generic steps, which may drain an eventcount's queue zombie in place, if the copy was the eventcount's last capability. Its finish puts an SPI back as the distributor's setup left it, not pending, level-triggered and routed to the boot core, or, for an LPI, drops its event's translation and pending state while its device is mapped and frees its LPI ([MSI and the GICv3 ITS](#msi-and-the-gicv3-its)). The entry is then free for a new handler, as seL4's `deletingIRQHandler` leaves it. Each of the two steps costs one unit. Revoking interrupt control deletes every handler and finishes any handler zombie a deferral left, since handlers, their copies and their zombies descend from it ([Derivation and revocation](#derivation-and-revocation)).
- **Runtime waits for `RWP`.** On a GICv3, a handler's disable waits for `GICD_CTLR.RWP` with the bound of the boot waits. One that runs out after boot is logged once per entry as an Error, naming the bit, and the operation goes on: the disable was posted, and step 1 above covers a fire before it takes. An SPI's path reads no memory, so a slow disable breaks no guarantee, and a panic there would stop the node for a slow distributor. At boot C13a's rule stands.
- **What C17 inherits.** The decoded calls are in `kernel/src/irq/syscall.rs`, which the test build's trap reaches now (calls 64 to 72): `aspis.kernel.interrupt_control`'s `get`, `msi_alloc` and `its_setup`, and `aspis.kernel.interrupt_handler`'s `ack`, `set_eventcount` and `clear`. Their packed arguments are decoded by `kirq::abi`, which refuses every reserved bit, so later calls keep their meaning. `msi_alloc` fills consecutive destination slots of one CNode, the slot its address names and those after it, as seL4's `Untyped_Retype` fills a window of its destination CNode: a run that would pass the CNode's last slot fails "invalid argument" before anything changes, and only the first slot is looked up. Through the ITS it fills the device's object, then its `count` handlers; through GICv2m, the handlers alone, the count rounded up to a power of two. C17 adds the IDL interfaces, the call and status numbers and the typed errors. "Unavailable" is a test-build status until then ([K30](#k30-results-and-error-names)).

### MSI and the GICv3 ITS

This section gives the mechanism behind [0055](../decisions/0055-interrupt-objects.md), rules 4 and 5. C13b built it, in `kernel/src/irq`, with the device-tree parsing, the encodings and the table layouts in `kirq::msi`, `kirq::lpi` and `kirq::its`, tested on the host. The orders follow Linux's `irq-gic-v2m.c` and `irq-gic-v3-its.c`, and Arm's GIC specification (IHI 0069).

- **Asking for MSIs.** A holder of the interrupt control capability asks for a number of MSIs, 1 to 64, for one device, named by its PCIe requester ID ([K35](#k35-naming-a-device-for-msi)), with a set of cores that have started; vector i targets the (i mod k)-th of its k cores ([K36](#k36-interrupt-targets)). The kernel translates the requester ID through the host bridge's `msi-map` to an MSI controller, picks free vectors, and puts a handler capability for each into consecutive empty slots of one CNode, as children of interrupt control. It returns the doorbell's physical address, vector 0's data, and the number of handlers it made. The PCIe driver (C20) programs the device; behind a translating SMMUv3, C20 maps the doorbell in the device's stream, as Linux's `iommu_dma_prepare_msi` does. Every check comes before anything changes.
- **QEMU `virt`.** Its device trees give a GICv2m frame (`v2m@8020000`, 64 SPIs from INTID 80) with a GICv2, and an ITS (`its@8080000`) with a GICv3, since `its` defaults to on. The PCIe host bridge's `msi-map` maps every requester ID to the same device ID at that controller. So `xtask`'s per-change configurations, `a72-v2` and `max-v3`, cover both, with no change to their options ([0036](../decisions/0036-qemu-configuration-and-test-builds.md)).
- **With a GICv2 and GICv2m.** A frame is a child of the GIC node with `compatible` `arm,gic-v2m-frame`. The kernel maps every one in the device window and reads its `MSI_TYPER`, which gives the SPIs it reserves for MSIs; the node's `arm,msi-base-spi` and `arm,msi-num-spis` together override it. As in Linux's `gicv2m_init_one`, only both, neither 0, replace both of `MSI_TYPER`'s fields. The kernel also needs each to be exactly one cell, as the binding defines them, where Linux's `of_property_read_u32` takes the first cell of a longer property. Anything else is logged and leaves `MSI_TYPER`'s. `kirq::msi::v2m_plan` decides each frame's use: the kernel uses a frame marked `msi-controller` whose SPIs are all below the lines; any other is logged and left unused. A used frame's SPIs are reserved, so only an MSI request makes their handlers. A frame left unused still sets an SPI pending when its doorbell is written, so the SPIs it may set are reserved too, and no handler is made for them: its valid overrides', since they exist for a frame whose `MSI_TYPER` is wrong, or else `MSI_TYPER`'s, clipped to the SPIs from INTID 32 and below the lines.
  - A request takes a block of the frame's SPIs: its count rounded up to a power of two, aligned to its size as an INTID, since a device that sends several messages changes the data's low bits. Every SPI of the block gets a handler, so a spare vector that the device raises is unbound, masked and logged, and never another driver's. A block never holds the kernel's UART's SPI. None free fails "unavailable".
  - Each SPI is made edge-triggered and routed to its core, both read back, then handled as in [Interrupt handlers](#interrupt-handlers). The doorbell is the frame's `MSI_SETSPI_NS` register, and vector i's data is the block's first INTID plus i.
  - No memory is used: a request through GICv2m names no untyped capability. Deleting each handler frees its SPI. GICv2m keeps no device state, so requests for one requester ID aren't limited to one: each takes another block.
  - **GICv2m can't tell devices apart:** any device can write any SPI of the frame, and a device still programmed with a freed SPI's data can raise it for its next owner. Before it deletes a device's handlers, C20 disables the device's MSI. Only an ITS, or an SMMU (C20), isolates devices.
- **The LPIs** ([K37](#k37-the-number-of-lpis)). Where the kernel uses an ITS, it takes 8192 LPIs at boot, INTIDs 8192 to 16383, with their tables: the property table, a byte for each LPI (its priority, `0xA0`, and its enable bit), which every redistributor shares; and each core's pending table, a bit for each INTID below 2^14. Both are cleaned to the point of coherency at boot. As each core starts, it gives its redistributor the tables while its LPIs are disabled: `GICR_PROPBASER` (14 ID bits) and `GICR_PENDBASER` (with `PTZ`, the table is zero), inner-shareable write-back, then `DSB SY` and `GICR_CTLR.EnableLPIs`. A base register that reads back non-shareable, or the reserved `0b11`, is written again non-cacheable. Once any core's `GICR_PROPBASER` reads back with a shareability other than the inner-shareable written, Outer Shareable included, every later change of a property byte is cleaned to the point of coherency, as Linux's `RDIST_FLAGS_PROPBASE_NEEDS_FLUSHING` and `gic_flush_dcache_to_poc` do. A core after one that rewrote `GICR_PROPBASER` non-cacheable writes that value at once, so a GIC whose redistributors share one property table's register never sees it change while another has LPIs enabled. The kernel trusts the readbacks: it doesn't read the GIC node's `dma-noncoherent`, which Linux uses for a GIC that claims a coherency it lacks (the RK3588's GIC-600). Neither QEMU nor the Pi 4 needs it, and it is left for hardware bring-up (MH). A core whose redistributor won't enable them, or has them enabled again at its setup after the boot cleared them, turns MSIs through the ITS off for the node, with a notice.
- **The ITS at boot.** An ITS is a child of the GIC node with `compatible` `arm,gic-v3-its`, with a `reg` of at least 128 KiB: the control frame, then the translation frame. The kernel maps every enabled one in the device window. One whose `status` is disabled is withheld from device untyped memory but never touched, as Linux's `its_of_probe` skips it ([The kernel's interrupt controller](#the-kernels-interrupt-controller)). Before the seal, and before any other core runs, it quiesces each, as Linux's `its_force_quiescent` does: it clears `GITS_CTLR.Enabled` and `ImDe` (GICv4.1) and waits, bounded, for `Quiescent`, since firmware may have left it reading memory the kernel is about to hand out, then writes `GITS_CBASER` and every `GITS_BASER<n>` with Valid clear. An ITS that won't quiesce stops the boot, naming it, as K39's does after a failure: it may read or write memory that becomes the root server's untyped memory ([0055](../decisions/0055-interrupt-objects.md), rule 4), and stopping before the seal is the one way to keep that memory from being handed out. Firmware may leave a redistributor's LPIs enabled too, with `GICR_PROPBASER` and `GICR_PENDBASER` in memory the memory map reports usable, such as EFI boot-services memory. So on a GICv3 the kernel goes over every redistributor of the node's regions before the seal, up to each region's `GICR_TYPER.Last`, those of cores it never starts included: where `GICR_CTLR.EnableLPIs` is set it clears it and waits for `RWP`, as Linux's `redist_disable_lpis` does, and where `GICR_TYPER.VLPIS` is set and `GICR_VPENDBASER.Valid` is set it clears Valid and waits for Dirty to clear, as Linux's `its_clear_vpend_valid` does. Whether EnableLPIs can be cleared is implementation defined, so one that stays set, or a virtual pending table that stays dirty, stops the boot, naming the redistributor, for the same reason. The kernel uses the first ITS marked `msi-controller`, and logs the others as quiesced and unused. It probes the page size of that ITS's device table's base register and, where one is needed, the collection table's ([K38](#k38-its-table-sizes)). An ITS that isn't physical, has no such base register, takes no page size, has no host bridge that names it, or whose device table would pass K38's bound is left unused, and the kernel takes no LPIs. The boot log says why.
- **The ITS's shared tables.** The command queue (`GITS_CBASER`), the device table and the collection table (`GITS_BASER<n>`) are kernel objects. Before the first MSI through the ITS, the root server sets the ITS up (`its_setup`) with untyped memory of the root job, once every core in the core table has started or been given up on: "busy" before that, so every core that will take an LPI has its collection. They belong to the root job ([0058](../decisions/0058-jobs-and-budgets.md), rule 5; C16 checks the job). A setup:
  1. checks, on every call, that the piece is RAM, not device memory, and large enough from its watermark for the tables not made yet (from 0 if nothing derives from it, since the first retype resets it): else "invalid argument", with the size in bits they need ([K38](#k38-its-table-sizes)). So a refusal comes before any table is made;
  2. retypes the tables not made yet, largest first (the device table, the command queue, then the collection table among equals), each aligned to its size, into the slots of the interrupt table's header page, which no capability names ([K40](#k40-a-revocation-that-meets-an-its-table)). Only the first retype may reset the piece and stop at a preemption point, before any table is made; the call is then made again. The tables are independent objects, so the call made again may present the same piece or another;
  3. cleans the tables to the point of coherency, then programs `GITS_CBASER` (64 KiB, inner-shareable write-back) and `GITS_CWRITER` = 0, and each base register, read back: `GITS_CBASER` must read back Valid, with its address and size, and each `GITS_BASER<n>` Valid, with its table's address, page size and pages, or the setup fails ([K39](#k39-waiting-for-the-its)). One that reads back non-shareable, or the reserved `0b11`, is written again non-cacheable. Each command is cleaned to the point of coherency whenever `GITS_CBASER` reads back other than inner-shareable, Outer Shareable included, as Linux's `ITS_FLAGS_CMDQ_NEEDS_FLUSHING`;
  4. enables the ITS, and for each core that has started sends `MAPC` of its collection, its index in the core table, to its redistributor, and `INVALL`, then a `SYNC` to each, and waits. A redistributor is named by its physical address where `GITS_TYPER.PTA` is set, else by `GICR_TYPER.Processor_Number`; QEMU's `PTA` is 0. A redistributor that `MAPC` can't name, or a core whose collection ID is past `CIDbits` ([K38](#k38-its-table-sizes)), fails the setup as K39 says.

  A second setup fails "busy"; one after a failure, "unavailable". A request through the ITS before its setup fails "unavailable". The root server should present a piece of exactly the size it is told, made for the tables alone: memory freed from that piece, or from an ancestor revoked down to the tables, can't be reused until the node stops ([K40](#k40-a-revocation-that-meets-an-its-table)).
- **A request through the ITS.** The kernel translates the requester ID to a device ID below the device table's entry count, and checks that the device has no MSIs, that the ITS's event ID bits allow the count, and that a run of LPIs is free. The device's object is retyped from untyped memory the caller supplies, into the first destination slot, and its handlers go into the slots after it. It belongs to the job whose untyped memory it is made from. Then:
  1. the object's header is written (the device and requester IDs, the count, the first LPI, the cores, and a bit for each event that has a handler), and the whole object is cleaned and invalidated to the point of coherency, whatever the shareability readbacks say, as Linux's `its_create_device` does: nothing programs the attributes of the interrupt translation table, and the zeros the retype wrote must be what the ITS reads, so an event no request mapped translates to nothing;
  2. `MAPD` of the device to its table, then for each event `MAPTI` to its LPI and its core's collection and `CLEAR` of any stale pending state, then a `SYNC` to each of the request's cores, and the wait. The LPIs' property bytes are still disabled, so nothing can fire before `CLEAR` drops a stale bit;
  3. the entries become live LPI handlers, edge-triggered, each with its core, device and event, and the property bytes are enabled;
  4. `INV` of each event, a `SYNC` to each core, and the wait;
  5. the handlers go into their slots. The doorbell is `GITS_TRANSLATER`, and event i's data is i, so vector 0's data is 0.

  A failed wait (K39) makes the request fail "unavailable", with its LPIs freed and its entries free again, and its object left in the first slot, which its deletion frees, with no command.
- **Commands and waits** ([K39](#k39-waiting-for-the-its)). The kernel writes each 32-byte command at the queue's write offset through the direct map, cleans it where the queue is non-coherent, then `DSB ISHST` and `GITS_CWRITER`. Every batch ends with a `SYNC` and waits for it, so the queue is empty when one starts: the largest batch, a request of 64 events over 8 cores, is 137 commands, far within the queue's 2047. The wait polls `GITS_CREADR` with a fixed bound and checks `Stalled` on each read. A failure disables the ITS, waits for it to be quiescent, and makes every later MSI operation through it fail "unavailable".
- **The device ID of a CPU write.** QEMU's ITS takes a write's device ID from the access's requester ID, and a CPU's store carries one too. The test build's in-QEMU tests find which device ID that is: on QEMU 11.1 it is 0, from every core, so the tests cover `GITS_TRANSLATER` end to end for device 0, the host bridge's 0000:00:00.0. They raise that device's MSIs by writing the doorbell as a 32-bit store, as a PCIe MSI write is (the translation frame also takes 16-bit writes of the low half), and raise other devices' through the ITS's `INT` command. If a later QEMU gave a CPU's write a device ID outside 0 to 7, the tests would fail and say so.
- **Masking an LPI** clears its property byte's enable bit, then, while its device is mapped and the ITS works, sends `INV` and a `SYNC` to its core, so its redistributor rereads it. Unmasking sets it in the same way. A dead LPI, or one whose device's object is gone, needs only the byte.
- **Deleting a device's table.** Whether the table is deleted directly, or because the memory it was made from is revoked or its job ends, the kernel first sends `DISCARD` for each of the device's events that still has a handler, which drops its translation and its pending state at whichever redistributor holds it, then `MAPD` (valid bit clear), then `SYNC` to each of its cores' redistributors, and waits for the ITS to finish. Only then does it free the table. The device's handlers become dead: every operation on one fails "object destroyed", and each keeps its LPI until its own last capability is deleted, so no capability ever names an LPI another device has. A dying handler whose device's object is freed before it finishes never reads that object again: its finish sends no command and frees only its LPI. The step costs 1 and one unit per event. After an ITS failure it sends no command, since the ITS is quiescent.
- **Deleting an LPI's handler** sends `DISCARD` of its event and a `SYNC` to its core, while its device is mapped and the ITS works, and clears its event's bit in its device's header, before its LPI is free.
- **The shared tables can't be deleted.** The ITS reads its command queue and its device and collection tables for as long as it is enabled, and they can't be replaced while it runs. No lookup names them, so no deletion reaches them, and a revocation that reaches them deletes every other descendant, leaves them, and succeeds, reporting how many it left ([K40](#k40-a-revocation-that-meets-an-its-table)).
- **Controllers beyond the GIC.** The kernel keeps every GIC frame it drives out of device untyped memory. The Pi 4's GIC-400 has no GICv2m frame, so a request there fails "unavailable": its host bridge's `msi-parent` is the BCM2711 root complex itself, an MSI controller the kernel doesn't drive ([K35](#k35-naming-a-device-for-msi)). Its upstream tree nests a root port, `pci@0,0` with `device_type` "pci", under the host bridge, which the kernel doesn't count as a second bridge. Its second-level controller and the BCM2711 PCIe root complex's MSI controller are user-space drivers' (C63, C20). C65 reads the GICv2m frames, the ITS and the ID mappings from ACPI's MADT and IORT.

## Memory objects and paging

### Memory objects and mappings

This section gives the mechanism behind [0057](../decisions/0057-memory-objects-and-the-pager-protocol.md), rules 1 to 3.

- **Making a memory object.** The caller supplies untyped memory of the job the object will belong to, the object's size in pages and its kind. A pager-backed object also takes an endpoint capability, normally badged; a default fetch timeout, which must be finite; and whether it is immutable. The pager receives a pager capability to the object.
- **The page index.** Each memory object keeps an index from page offset to its state: absent, pending (with the frame allocated for the request), resident (with its frame), or shared with clones. Index nodes come from the object's job.
- **Allocation.** An anonymous object or a clone takes a zero-filled frame from its job on first touch, and a frame of its own when a write needs one. A pager-backed object's frame is allocated from its job before the page request is sent ([Waiting for a page](#waiting-for-a-page)).
- **Mapping.** Map takes a capability to the memory object with the rights asked for, the address space's capability with the write right, an address, a range of the object, the rights (read, write, execute), and a fetch timeout.
  - A mapping may not be both writable and executable. Mapping executable needs the read right.
  - If no fetch timeout is given, the mapping takes the default set on the pager-backed object its pages come from, or for a clone, on the object at the root of its chain of clones. A mapping whose pages come from no pager must name one ([0056](../decisions/0056-faults-and-page-fetch-deadlines.md), rule 4).
  - Page tables and mapping records come from the address space's job, or, for the root server's address space, from the root job. If that job has no free memory, Map fails at once with "no memory".
  - The mapping record keeps a copy of the memory-object capability presented, as a child of it, with the rights the mapping needs ([0049](../decisions/0049-capability-spaces-rights-and-revocation.md), rule 4). Revoking or deleting that copy unmaps the range. Unmap deletes the copy.
  - A Map of the kernel interface library's object is checked further ([The kernel interface library](#the-kernel-interface-library)).
- **Mapping records.** The kernel records each mapping against its memory object, so that it can unmap a page in every address space that maps it, on Evict, Clean, decommit, a copy-on-write break, or destruction.
- **Listing mappings.** With the address space's capability with the read right, listing returns, for each mapping, its range, its rights, its fetch timeout, its offset in the object, and the object's badge if it is pager-backed. With the write right, it can also return a capability to a listed mapping's memory object, with the read right, and with the write right if the mapping is writable. That capability is derived from the mapping's own copy, so revoking the object's capability, or unmapping, reaches it ([0057](../decisions/0057-memory-objects-and-the-pager-protocol.md), rule 3). How a list longer than one message is returned is open ([K41](#k41-listing-in-pages)). Revoking the address-space capability used to list doesn't reach the capabilities a listing yields ([K42](#k42-capabilities-yielded-by-listing)).

### Copy-on-write clones

This section gives the mechanism behind [0057](../decisions/0057-memory-objects-and-the-pager-protocol.md), rule 4.

- **The call.** Cloning takes a capability to the original, a range of it, and untyped memory of the job the clone will belong to. The clone is a new anonymous object.
  - If the original is anonymous, the call needs the write right on it, and the clone's job must be the original's job or a descendant of it. This makes a snapshot clone of the pages the original holds.
  - If the original is pager-backed or immutable, the call needs only the read right, and the clone's job may be any job.
  - A clone is anonymous, so cloning a clone needs the write right on it, and the new clone's job must be that clone's job or a descendant of it, because the new clone shares the frames the cloned clone holds ([0057](../decisions/0057-memory-objects-and-the-pager-protocol.md), rule 4; [0049](../decisions/0049-capability-spaces-rights-and-revocation.md), rule 2).
- **Snapshot pages.** For each resident page the anonymous original holds in the range, the kernel shares the frame between the original and the clone, counts the sharing in the frame's share count, and write-protects the page in every mapping of either side. A write on either side gives the writer's object a new frame from the writer's object's job, copies the page into it, and drops the writer's share of the old frame. The old frame stays charged to the job that made it until no object shares it.
- **Read-through pages.** Pages the clone hasn't written, and that the cloned object doesn't hold itself, read through to the pager-backed root original. A fault on such a page in the clone is resolved through the root original's page index. If the page is resident there, the clone maps that frame read-only. If not, the fault becomes a page request to the root original's pager, charged to the root original's job. A write copies the page into the clone, from the clone's job. Evicting the page from the root original unmaps it in every clone that reads it through.
- **Immutable originals.** An immutable object's pages never change, so a clone of one shares its frames, and a write copies the page into the clone, from the clone's job.
- **Clones of clones.** A clone of a clone shares the frames the cloned clone holds, as snapshot pages, and reads through to a pager-backed root original for pages neither holds. Pages neither holds of an immutable root share the root's frames.
- **Pinned pages.** A page pinned as an IPC buffer is copied into the clone at once, charged to the clone's job. If that job has no free memory, the clone call fails with "no memory".
- **Destroying an original.** Destroying an anonymous original destroys its snapshot clones and removes their mappings. What a read-through clone sees when its pager-backed original is destroyed is open ([K46](#k46-a-read-through-clone-whose-original-is-destroyed)).
- **Structure.** Whether shared pages live in a hidden node apart from both sides, as Fuchsia's snapshot clones do, or in chains of shadow objects, as Mach's do, and how chain length is bounded, is open ([K47](#k47-the-structure-of-shared-pages)).
- **Long operations.** Cloning a large range, a copy-on-write break on a page mapped in many address spaces, and destroying an original with many clones have preemption points ([The kernel lock and long operations](#the-kernel-lock-and-long-operations)).

### The pager protocol

This section gives the mechanism behind [0057](../decisions/0057-memory-objects-and-the-pager-protocol.md), rules 5 to 8. The faulting thread's side of a page request is in [Waiting for a page](#waiting-for-a-page).

**Page requests.** When a thread touches a missing page of a pager-backed object, the kernel allocates the frame from the object's job, marks the page pending in the object's page index with the frame, and queues the thread on the pager's endpoint as a sender of the page request. The kernel never buffers the message. The request donates no scheduling context.

The page request is an IPC message defined in the IDL ([0059](../decisions/0059-the-kernel-interface-library.md), rule 2): a one-way request of `aspis.kernel.pager/1` on the common call header ([0064](../decisions/0064-the-call-header-and-wire-encoding.md), rule 9). The pager answers with Supply or Fail, never with a reply. It carries:

- the object's badge;
- the page's offset;
- a suggested length;
- the kind of access: read, write or execute;
- a reference to the frame the kernel allocated.

There is one request per page. One thread carries it until the pager receives it. Whether a higher-priority thread that joins a request becomes its carrier is open ([K44](#k44-priority-of-a-page-request)).

**Filling the frame.** The pager fills the pending frame through its pager capability. Which way it does so is open ([K43](#k43-how-a-pager-fills-a-frame)), but either way it needs no memory of its own per page, and no writable mapping of the page outlasts Supply or Fail.

**Pager operations.** Each takes the pager capability, an offset and a length.

- **Supply** installs the filled pages in the object and clears their pending marks. It maps nothing and needs no memory. Waiting threads resume and repeat the access. Each maps the page on its own fault, from its own address space's job. A page supplied after every waiter has gone is kept.
- **Fail** takes an error key: the interface ID, major and code of a typed error, 36 octets ([0065](../decisions/0065-typed-errors-and-minor-versions-on-the-wire.md), rules 1 and 2). It clears the pending marks in the range and frees their frames. Every waiting thread gets a page-unavailable fault with that key. The full error stays with the pager. Where the kernel keeps the key until every waiting thread's fault is delivered, and how a handler asks the pager for the full error, are open ([K74](#k74-keeping-a-fails-error-key)).
- **Read-ahead** asks the kernel to allocate frames for further pages, from the object's job, and mark them pending, so the pager can fill and supply them. Pages for which the job has no free memory are skipped, and no memory request is sent.
- **Query** reports which pages in the range are dirty. Whether it also reports which pages were accessed, for a pager's LRU, is open ([K48](#k48-telling-a-pager-which-pages-are-least-recently-used)).
- **Clean** write-protects the range in every mapping and clears its dirty state, so the pager can write the pages back and see later writes.
- **Evict** unmaps the range everywhere, including in clones that read it through, and frees its frames to the free memory of the object's job. It skips pinned frames. Threads waiting on a word in an evicted page keep waiting, because word waiters are keyed by memory object and offset. What Evict does to a pending page is open ([K45](#k45-evicting-or-decommitting-a-pending-page)).

Evicting, cleaning or unmapping a large range is a long operation, with preemption points ([The kernel lock and long operations](#the-kernel-lock-and-long-operations)).

### Decommit

This section gives the mechanism behind [0057](../decisions/0057-memory-objects-and-the-pager-protocol.md), rule 8.

- **The call.** Decommit takes a capability to an anonymous memory object, a clone included, with the write right, and a range.
- **What it does.** It unmaps the range in every mapping of the object, and drops the object's pages in it. A frame the object owns alone returns to the free memory of the object's job. A frame shared with another clone loses only this object's share, and stays charged to the job that made it until no object shares it.
- **The next touch.** A page of an anonymous object, or a page a snapshot clone held, reads as zeros on its next touch. A page of a clone of a pager-backed object reads through to the root original again.
- **Pinned frames** are skipped ([0057](../decisions/0057-memory-objects-and-the-pager-protocol.md), rule 8). A pending page is open ([K45](#k45-evicting-or-decommitting-a-pending-page)).
- **Word waiters** on a decommitted page stay queued, since the key doesn't change ([Word waits](#word-waits)).
- **Long ranges.** Decommitting a large range is a long operation, with preemption points.
- **Use.** Runtimes and allocators decommit pages they don't need when the memory-pressure eventcount advances ([Memory requests and reclaim](#memory-requests-and-reclaim), step 3 of reclaim). A piece that empties can then be taken back by the memory server.

## Faults

### Fault delivery

This section gives the mechanism behind [0056](../decisions/0056-faults-and-page-fetch-deadlines.md), rules 1 to 3.

**Setting the endpoints.** A thread's fault endpoint and timeout endpoint are set through the thread's capability with the write right.

- The thread keeps its own copy of each endpoint capability presented, in a slot of the thread, as seL4 17.0.0 does with `tcbFaultHandler` and `tcbTimeoutHandler`. Each copy is a child of the capability presented ([Kernel bindings that hold capabilities](#kernel-bindings-that-hold-capabilities)). Revoking the capability presented, or deleting the thread's copy, unsets the endpoint. Deleting the capability presented leaves the copy, under its parent ([Derivation and revocation](#derivation-and-revocation)).
- An endpoint set as either needs the write right, and grant or grant-reply, as seL4's `validFaultHandler` checks (C12).
- Setting an endpoint again replaces the copy. Passing no capability unsets it.

**Sending a fault.**

- The kernel sends a fault as a call on the faulting thread's behalf. The thread is queued as a sender on the endpoint, as a faulting thread is in seL4, so the kernel never buffers the message itself. A receive delivers it as a call on the handler's reply object, composing the message from the thread's fault record then (C14).
- The message carries the badge of the thread's copy of the endpoint capability, which tells the handler which thread faulted.
- A fault sent to the fault endpoint donates the thread's scheduling context, as in seL4. A fault sent to the timeout endpoint, a timeout fault or a context-withdrawn fault, donates none, so the handler on a timeout endpoint runs on its own scheduling context.
- The handler's reply resumes the thread. The kernel reads none of its contents. A delivered fault that is canceled, or whose reply object or donated-to handler is destroyed, ends with no result too, and the thread goes on as its fault's kind allows (C14). After a fault on the fault endpoint it re-executes the faulting instruction, and faults again if the cause remains, as after a reply. After a timeout fault it goes on where its budget ran out, once it holds a context with a refill. After a context-withdrawn fault it stays where it was, without a context, until something gives it one. A handler that changes the thread's registers does so through the thread's capability before it replies ([0061](../decisions/0061-debugging.md), rule 3). This departs from seL4, whose fault replies may set registers ([0047](../decisions/0047-the-kernel-follows-sel4.md), rule 3).
- If the thread has no fault endpoint, the kernel suspends the thread and logs the fault ([0042](../decisions/0042-log-ring-and-panic-path.md), rule 1). A thread with no timeout endpoint gets no timeout or context-withdrawn faults.
- **A fault in flight when its endpoint is unset** ([K50](#k50-a-fault-in-flight-when-its-endpoint-is-unset), settled with C12). A fault still queued on the endpoint whose copy is deleted is withdrawn, and the thread is then one with no such endpoint: without a fault endpoint it is suspended and the fault logged; without a timeout endpoint, a timeout fault becomes a wait for the refill, and a context-withdrawn fault a silent strand. A fault already delivered stands until its reply object is replied to or destroyed, or the thread's wait is canceled, since the endpoint plays no further part, as in seL4. A reply resumes the thread; a cancel or a destruction ends the fault with no result, and the thread goes on as its fault's kind allows: one on the fault endpoint re-executes its instruction, and faults again if the cause remains. C12 built the queued half for its own faults, and C14 for faults queued on real endpoints: the unbind step takes the thread out of the endpoint's queue. C15's page-unavailable faults take the same path.
- **The fault record** (C12). The kernel keeps the fault's kind, syndrome, PC and address in the thread until the handler replies, so C14's IPC builds the message from it. An abort from EL0 is an unmapped fault when its fault status code is an address size, translation, access-flag or permission fault; an alignment fault, an external abort, a parity or ECC error or a TLB conflict is a user exception. A `BRK` is a debug fault, and any other debug exception from EL0 a user exception ([K70](#k70-hardware-debug-state)). A system call from EL0, until C17's ABI, is an unknown-system-call fault carrying the `SVC`'s immediate.

**The fault message.** Every fault message names its kind, as its method number, and carries the program counter and the exception syndrome. Whether the syndrome is raw or decoded is open ([K49](#k49-the-syndrome-in-a-fault-message)).

C14's message is provisional, until C15 writes `aspis.kernel.fault/1` in the IDL and its generated encoders replace it (`crates/kipc`'s `msg::fault`). It is a request on the common call header, label 0, no capabilities and 64 octets long. The four register words are the call header: word 0 names the kind as its method, with a deadline of 0 and an all-zero request ID. The body is four words in the handler's IPC buffer, as big-endian octets: the PC, the raw `ESR_EL1`, the address (or the call's number, or a context's badge), and for a timeout fault the time used. The address is `FAR_EL1` only where the architecture defines it: an instruction or data abort whose `ESR_EL1.ISS.FnV` is clear, a PC alignment fault or a watchpoint. Otherwise it is 0, since a core keeps the address of the last abort it took, which may be another job's. A handler without a buffer gets the header alone.

Each kind then adds these fields:

| Kind | Fields |
|---|---|
| Capability | The capability address, and what failed: no capability there, the wrong type, or a missing right |
| Unmapped | The address, and the access: read, write or execute |
| Page unavailable | The address, the object's badge, and the pager's error key ([The pager protocol](#the-pager-protocol)) |
| Page deadline | The address, the object's badge, and whether the fetch timeout passed or the wait was canceled |
| Memory | The address, what the memory was for (a frame, or kernel memory for the fault), and why it couldn't be had: the limit with nothing to evict, a refusal, a timeout or a cancel |
| User exception | The syndrome's exception class and its details |
| Unknown system call | The call's number |
| Timeout | The scheduling context's badge, and the time used |
| Context withdrawn | The withdrawn scheduling context's badge |
| Debug | The kind of debug event (breakpoint, watchpoint or single step), and the address |

Each kind is a method of the `[local]` interface `aspis.kernel.fault/1`, on the common call header, and each has a generated grammar ([0059](../decisions/0059-the-kernel-interface-library.md), rule 2; [0064](../decisions/0064-the-call-header-and-wire-encoding.md), rule 9). A handler that doesn't know a kind treats it as fatal: its generated dispatcher hands the unknown method to the handler, which doesn't reply, so the thread stays stopped ([Messages the kernel sends](call-language.md#messages-the-kernel-sends)).

### Waiting for a page

This section gives the steps behind [0056](../decisions/0056-faults-and-page-fetch-deadlines.md), rule 4, and [0057](../decisions/0057-memory-objects-and-the-pager-protocol.md), rules 6 and 7. The rules for charging memory are [0058](../decisions/0058-jobs-and-budgets.md), rule 6.

**At the fault.** When a thread faults on a page of a pager-backed object that isn't resident:

1. The kernel arms the thread's fetch timeout, from the faulting thread's own mapping. The timeout covers every step below, the wait for memory included ([0056](../decisions/0056-faults-and-page-fetch-deadlines.md), rule 4).
2. If the page is pending, the thread joins the outstanding request, and waits on the page.
3. Otherwise, the kernel takes a frame for the page from the memory object's job. If that job has no free memory, the kernel sends a memory request on the thread's behalf, and the thread waits for memory ([Memory requests and reclaim](#memory-requests-and-reclaim)). A refusal becomes a memory fault.
4. With the frame in hand, the kernel marks the page pending in the object's page index, and sends a page request that names the frame to the pager's endpoint ([The pager protocol](#the-pager-protocol)). The thread is queued on that endpoint as a sender, carrying the request.

A fault on an anonymous object's missing page takes a zero-filled frame from the object's job, and waits for memory only as in step 3.

**When the page arrives.** Supply installs the page and clears its pending mark. Each waiting thread resumes and repeats the access. Its own mapping of the page, with its page tables and mapping records, is made then, from its address space's job, as on any fault. If that job has no free memory, that thread alone waits for memory or takes a memory fault.

**When the fetch timeout passes.** The kernel first detaches the thread, then sends the fault to the thread's fault endpoint.

- A thread waiting for memory takes a memory fault, marked timed out. A memory request the memory server hasn't received is withdrawn ([K51](#k51-memory-waits-on-the-fault-path)).
- A thread waiting on the page takes a page-deadline fault.
- If the pager hasn't received the request, and this thread was carrying it, the request passes to the next thread waiting on the page. If none is waiting, the request is dropped, the pending mark cleared and the frame freed.
- If the pager has received the request, it stays outstanding for the other waiters, until Supply, Fail or Evict covers the page.

**When the wait is canceled.** Canceling the thread ([IPC deadlines and cancellation](#ipc-deadlines-and-cancellation)) detaches it in the same way, and the thread takes its fault at once, marked canceled: a memory fault if it was waiting for memory, a page-deadline fault if it was waiting on the page.

**Afterward.** A page supplied after every waiter has gone is kept. A thread that faults again on a page whose request is still outstanding joins that request, and no second request is sent. A request dropped before the pager received it is gone, and the next fault sends a new one.

The fetch timeout's unit and range are open ([K52](#k52-the-fetch-timeouts-representation)).

## Jobs and memory reclaim

### Job capabilities

This section gives the mechanism behind [0058](../decisions/0058-jobs-and-budgets.md), rules 1, 3, 4 and 9.

- **Who holds them.** A job's capability is held by its manager, which made the job: the root server for the jobs it spawns into before the process manager runs, the process manager for the native processes it spawns, or the POSIX process server for POSIX processes ([0061](../decisions/0061-debugging.md), rule 4). The memory server holds a capability to each job it lends to, which lets it give and take back memory only. A process doesn't hold its own job's capability. It holds untyped memory of its job ([Untyped memory and kernel records](#untyped-memory-and-kernel-records)).
- **Operations:**
  - make a child job, from the job's memory, with a reservation carved from the job's reservation, a limit no more than the job's, and a CPU share carved from the job's;
  - give the job a piece of untyped memory, which the kernel records as the job's and indexes, and which yields an untyped capability for the piece. The kernel refuses a piece that would take the job, or any ancestor, past its limit ([0058](../decisions/0058-jobs-and-budgets.md), rule 4);
  - take back an empty piece the job holds above its reservation ([Untyped memory and kernel records](#untyped-memory-and-kernel-records));
  - set the job's limit and its memory endpoint;
  - stop every thread in the job and its descendants, and resume them;
  - list those threads, each with its address space, and get a capability to a listed thread or address space;
  - end the job ([Ending a job](#ending-a-job)).
- **Rights.** Which rights each operation needs, and how the memory server's capability is limited to giving and taking back memory, is open ([K53](#k53-rights-on-a-jobs-capability)).
- **Listing.** How a list of threads longer than one message is returned is open ([K41](#k41-listing-in-pages)).
- **Stopping.** Stopping a job suspends each of its threads, and its descendants' threads, as [Suspending a thread](#suspending-a-thread) says. Stopping doesn't cancel a thread's current wait ([0061](../decisions/0061-debugging.md), rule 3). Stopping and resuming are long operations, with preemption points.

### Memory requests and reclaim

This section gives the mechanism behind [0058](../decisions/0058-jobs-and-budgets.md), rules 6 and 7.

**Memory requests.** When a fault needs memory and the job responsible has none free:

1. The kernel sends a memory request to the job's memory endpoint, on the faulting thread's behalf, as it sends a page request: the thread is queued as a sender, and no scheduling context is donated. The request is a one-way request of `aspis.kernel.memory_request/1` on the common call header ([0064](../decisions/0064-the-call-header-and-wire-encoding.md), rule 9).
2. The request carries the job's badge, the amount needed, what it is for (a page frame, a page-table page, or a kernel record), and whether the job, or an ancestor, is at its limit. How the request says which job is at its limit is open ([K54](#k54-reclaim-at-a-limit)).
3. The memory server answers through its capability to the job, not with a reply, with one of: memory lent, and the kernel adds the pieces to the job, and the thread repeats its access; memory freed within the job, and the thread repeats its access; or a refusal, and the thread gets a memory fault.

A memory fault says whether the refusal came with the job or an ancestor at its limit, and whether the thread's wait timed out or was canceled ([Fault delivery](#fault-delivery)). The mapping's fetch timeout bounds the wait, and a cancel ends it at once ([Waiting for a page](#waiting-for-a-page)). How a memory request is withdrawn, and whether it passes between threads, is open ([K51](#k51-memory-waits-on-the-fault-path)).

**A runtime's request.** An explicit call that needs memory, such as making an object, never sends a memory request. It fails at once with "no memory". The runtime then calls `aspis.memory/1` on the job's memory endpoint, which its startup block carries ([The startup block](#the-startup-block)). The memory server lends as it does for a fault and then replies, or refuses with a typed error ([0058](../decisions/0058-jobs-and-budgets.md), rule 6). The interface's methods and errors are C83's.

**Reclaim below a limit.** The memory server frees memory in the order [0058](../decisions/0058-jobs-and-budgets.md), rule 7 gives, stopping as soon as it has enough:

1. it takes back empty pieces that jobs hold above their reservations, each with the single take-back operation ([Untyped memory and kernel records](#untyped-memory-and-kernel-records));
2. it asks pagers to evict clean pages held in borrowed memory, skipping pinned frames;
3. it advances the node's memory-pressure eventcount, so runtimes and allocators decommit what they don't need ([Decommit](#decommit)), waits a short time, and takes back the pieces that emptied;
4. it asks pagers to write back and evict dirty pages held in borrowed memory.

How the memory server and pagers tell pages in borrowed pieces from pages in reserved ones is open ([K56](#k56-targeting-borrowed-memory)). The memory server asks pagers with a deadline ([0054](../decisions/0054-ipc-endpoints.md), rule 5).

**When the memory server can't lend.** When the job responsible, or an ancestor, is at its limit, or the reclaim steps above found too little, the memory server lends nothing more. It has the pagers of the job's own objects evict clean pages of the job, least recently used first, wherever those pages sit, reserved or borrowed, and answers "memory freed" once a page is free. It refuses only if nothing can be evicted ([0058](../decisions/0058-jobs-and-budgets.md), rule 6). When an ancestor's limit is the one reached, the memory server first reclaims within that ancestor's subtree, from memory above reservations, and lends what it frees within the limit. Open: how the memory server finds the pagers of a job's objects ([K54](#k54-reclaim-at-a-limit)); which jobs in a subtree it evicts from first ([K55](#k55-reclaim-under-an-ancestors-limit)); how a pager knows its least recently used pages ([K48](#k48-telling-a-pager-which-pages-are-least-recently-used)); and whether it also writes back dirty pages ([K57](#k57-dirty-pages-at-a-limit)).

### Ending a job

This section gives the mechanism behind [0058](../decisions/0058-jobs-and-budgets.md), rule 10.

Ending a job takes these steps, with preemption points between them and within each ([The kernel lock and long operations](#the-kernel-lock-and-long-operations)):

1. Stop every thread in the job and its descendants.
2. Unregister every IPC buffer that is a page of a memory object of the job or a descendant ([IPC buffers](#ipc-buffers)).
3. Revoke every piece of untyped memory the job and each descendant hold, reserved and borrowed, deepest descendants first. That destroys every object made from them, including the snapshot clones of their anonymous objects. A device's interrupt translation table is destroyed only after the kernel has unmapped the device in the ITS ([MSI and the GICv3 ITS](#msi-and-the-gicv3-its)). The ITS's shared tables belong to the root job, which never ends, so ending a job never meets them.
4. Return borrowed pieces to the pool, and the reservation and CPU share of the job to its parent.

What happens to read-through clones of the job's pager-backed objects, which may belong to other jobs, is open ([K46](#k46-a-read-through-clone-whose-original-is-destroyed)).

## The kernel interface library

The library's decisions are in [0059](../decisions/0059-the-kernel-interface-library.md). This section gives the mechanism. It is settled with C17.

**Packaging.**

- The crate `aspis-kernel-interface` is built for EL0 and linked on its own, as a position-independent object. The build checks that the result has no writable loadable segment and no dynamic relocations, and fails if it has either.
- The build embeds the linked library in the kernel's image as page-aligned data. The stub's relocation of the kernel ([0035](../decisions/0035-toolchain-image-linkage-and-esp-layout.md), rule 2) never touches it, and the kernel never executes it.
- At boot the kernel makes those pages the library's resident immutable memory object, and gives the root server a capability to it ([What the root server receives](#what-the-root-server-receives)). The object is a boot object: it belongs to no job and is never destroyed.

**Mapping.**

- Whoever creates an address space maps the library's memory object into it with the ordinary Map operation: the library's read-only data read-only, and its code read-only and executable. Where it is mapped is open ([K60](#k60-where-the-library-is-mapped)).
- The kernel recognizes the library's memory object, which it made at boot. A Map of that object that asks for execute must cover exactly the library's code segment, at its own offset and size, or it is refused.
- The kernel records the code mapping's range in the address space. An address space has at most one such mapping. While the address space exists, the kernel refuses to unmap, remap or move that range.
- A software breakpoint in the library would need a private clone mapped in its place, which this forbids. Debuggers use hardware breakpoints there ([Debugger access to threads and memory](#debugger-access-to-threads-and-memory)).

**The call check.**

- On a system call, the kernel takes the address of the trapping instruction, which is `ELR_EL1` less 4, and compares it with the address space's recorded code range. A call from outside the range becomes an unknown-system-call fault carrying the call's number ([Fault delivery](#fault-delivery)).
- The check costs one range comparison per call. Whether the kernel also checks each call's place is open ([K58](#k58-whether-the-call-check-also-checks-the-calls-place)).
- An address space with no library mapping can make no system call. Its threads can only fault.

**The entry table.**

- The library starts with an entry table. It lists each interface the library supports, by interface ID and major version, with the offset from the library's base of that version's table of functions.
- Each function table holds offsets from the library's base too. No table holds an absolute address, so the library needs no relocation wherever it is mapped.
- A program's runtime reads the library's address from its startup block ([The startup block](#the-startup-block)), looks up the interface versions it was built for, and calls through their function tables.
- The library carries every major version still in its support period ([0059](../decisions/0059-the-kernel-interface-library.md), rule 6). The period is D115's ([K61](#k61-support-period-of-the-librarys-major-versions)).
- The table's field widths and other details are open ([K59](#k59-the-entry-tables-details)).

**Until C17: the test trap** (C12, C14, C13b). The in-QEMU tests need EL0 threads that reach the kernel, before the entry table and the private ABI exist. In test builds only, `svc #0x7e57` is a test trap (`kernel/src/testing/trap.rs`), with the call's number in x8: end, yield, report a value, sleep until a deadline, revoke, delete and cancel (C12); and C14's call, receive, reply, reply and receive, send, send without blocking, cancel badged sends, the eventcount's advance, read and wait, the wait set's add, remove and wait, binding and unbinding an eventcount, and registering an IPC buffer; and C13b's interrupt calls, 64 to 72 ([Interrupt handlers](#interrupt-handlers), "What C17 inherits"). The IPC calls take [K28](#k28-message-and-buffer-layout)'s registers, and every call returns its status in x0. Revoke, delete, cancel badged sends, removing a wait-set entry, unbinding an eventcount, registering an IPC buffer, setting and clearing a handler's eventcount, an MSI request and setting the ITS up restart from a preemption point, as C17's calls will. The trap decodes its registers and calls the kernel's IPC calls (`kernel/src/ipc/syscall.rs`), which C17's entry table calls in its place. C14 replaced C12's stand-ins for endpoints, the call to a thread and its receive and reply, with real endpoints. In production every system call is an unknown-system-call fault. `cargo xtask check-production` fails on the trap's marker, on the EL0 test programs' marker, and on the trap's `svc` instruction, as on the test-build marker ([0036](../decisions/0036-qemu-configuration-and-test-builds.md), rule 8). C17's ABI replaces it.

**The runtime crate.** `aspis-rt` wraps the entry table in Rust. Early servers use it directly, and relibc's ASPIS backend and any later `std` port are built on it ([0059](../decisions/0059-the-kernel-interface-library.md), rule 8).

**Operations built from several calls.** An interface may include operations that the library builds from several system calls. The first is the capability-table copy ([Copying a capability table](#copying-a-capability-table)).

**The kernel's own messages.** Fault messages, page requests and memory requests aren't part of the private ABI. They are requests of three `[local]` interfaces with wire grammars, which user-space servers implement ([Endpoint operations and messages](#endpoint-operations-and-messages); [0059](../decisions/0059-the-kernel-interface-library.md), rule 2).

**Names and errors.** The library's interfaces are `[kernel]` interfaces named `aspis.kernel.<object>`, such as `aspis.kernel.eventcount` ([0059](../decisions/0059-the-kernel-interface-library.md), rule 1; [Kernel interface names](call-language.md#kernel-interface-names)). Their calls render in canonical text with the target `-`. Their failures are typed errors of their own interfaces; the raw status numbers stay private ([0065](../decisions/0065-typed-errors-and-minor-versions-on-the-wire.md), rule 8).

## Processes and spawn

### Native spawn and program loading

This section gives the mechanism behind [0060](../decisions/0060-processes-native-spawn-and-elf.md), rules 2 and 3.

**Arguments.** Spawn, a call on the process manager, takes:

- the executable: a capability to an immutable memory object, with the read right;
- the job to run in: untyped memory that belongs to that job, of a job the spawner manages;
- the initial capabilities, each with a name;
- the environment block ([0025](../decisions/0025-twelve-factor-app-contract.md), rule 4).

The initial capabilities can outnumber one message's three, so spawn is a builder session: a call opens it, each `add` call carries up to three named capabilities, and a last call starts the process ([0060](../decisions/0060-processes-native-spawn-and-elf.md), rule 2; [0066](../decisions/0066-capability-parameters-and-server-streams.md), rule 3).

It returns the process's ID, or a mark that it has none, and a capability to the main thread. These are open:

- how the spawner checks that the untyped memory belongs to a job it manages, and how a caller gets a job to spawn a child into ([K62](#k62-how-a-spawner-knows-the-job));
- which rights the main-thread capability carries ([K63](#k63-rights-of-the-main-thread-capability));
- what the process gets beyond the initial capabilities named in spawn, so that its runtime can make its own threads ([K64](#k64-what-a-runtime-needs-to-make-its-own-threads));
- how a process spawned before it can be named learns its ID later ([K67](#k67-a-process-named-after-it-starts)).

**Loading.** The spawner does these steps, making every object from the job's untyped memory:

1. It checks the ELF headers: ELF64, little-endian, `EM_AARCH64`, type `ET_DYN`, and program headers inside the file. It refuses a segment that is both writable and executable, since the kernel would refuse the mapping ([0048](../decisions/0048-kernel-memory-and-address-spaces.md), rule 6), and a `PT_INTERP` header while dynamic linking is open ([0060](../decisions/0060-processes-native-spawn-and-elf.md), rule 6; [K73](#k73-dynamic-linking)).
2. It makes the address space, the capability space and the main thread.
3. It chooses a load base, and maps each `PT_LOAD` segment:
   - a read-only segment, in place from the executable's memory object;
   - a writable segment, as a clone of that range of the executable's memory object, made in the job ([Copy-on-write clones](#copy-on-write-clones)). How the tail of the segment's last page is zeroed is open ([K66](#k66-the-tail-of-a-writable-segment)).
4. It makes an anonymous memory object for the zero-filled part of each writable segment beyond its file data, and maps it after the clone.
5. It makes the main thread's stack, as an anonymous memory object, and the main thread's IPC buffer, which it touches and registers ([IPC buffers](#ipc-buffers)).
6. It maps the kernel interface library ([The kernel interface library](#the-kernel-interface-library)).
7. It fills the startup block, and maps it read-only.
8. It installs the initial capabilities, and the job's memory endpoint, in the new capability space.
9. It sets the main thread's fault endpoint to itself, its program counter to the entry point, its stack pointer, and `x0` to the startup block's address.
10. It starts the main thread.

The program's own code runs only after the last step.

### The startup block

This section gives what [0060](../decisions/0060-processes-native-spawn-and-elf.md), rule 4 calls the startup block. It is a read-only page the spawner fills. It holds:

- the block's version;
- the kernel interface library's address ([0059](../decisions/0059-the-kernel-interface-library.md), rule 5);
- each initial capability's name and slot;
- the environment block's address and length;
- the slot of the job's memory endpoint, a capability badged for the job, on which the runtime asks for more memory ([0058](../decisions/0058-jobs-and-budgets.md), rule 6);
- the process's ID, or a mark that it has none;
- the main thread's stack, and its thread-pointer area.

The runtime crate, `aspis-rt`, reads the block, and sets the main thread's `TPIDR_EL0` from it. The block's layout is open ([K65](#k65-the-startup-blocks-layout)).

## Debugging

### The panic symbol table

This section gives the mechanism behind [0061](../decisions/0061-debugging.md), rule 2.

**The table.** After the kernel is linked, the build reads the kernel's ELF and writes a table of its function symbols.

- Each entry holds a 32-bit offset from the kernel's start, and the symbol's name.
- Entries are sorted by offset, so the kernel finds a frame's symbol by binary search.
- Offsets need no relocations, so the table doesn't depend on where the stub places the kernel.
- The build writes the table in a fixed order from the pinned build's output, so it is reproducible ([0038](../decisions/0038-reproducible-builds-and-provenance.md), rule 1).

**The build ID** is a digest of the kernel's ELF, computed by the build. Which hash, and the table's exact format, are open ([K68](#k68-the-symbol-tables-format-and-the-build-ids-hash)).

**Carrying it.** The stub carries the table in a section of its own, beside `.kernel` ([0035](../decisions/0035-toolchain-image-linkage-and-esp-layout.md), rule 3). At boot it copies the table right after the kernel's image, inside the range that the memory map types as kernel image ([0041](../decisions/0041-boot-abi.md), rule 3). A new, non-critical boot-information record gives the table's address and size, and carries the build ID. The kernel's direct map covers the kernel image's range read-only ([Address-space layout](#address-space-layout)), so the panic path reads the table there.

**At a panic,** the kernel prints each frame of the backtrace as symbol and offset, and the build ID. Without the record, it prints offsets from the kernel's start. The host tool `cargo xtask symbolize` turns those into file and line, from the release's unstripped ELF.

### Debugger access to threads and memory

This section gives the operations behind [0061](../decisions/0061-debugging.md), rule 3.

**On a thread's capability.**

- With read: read the thread's state, its general registers, stack pointer, program counter, `PSTATE`, `TPIDR_EL0`, and floating-point and SIMD registers.
- With write, also:
  - write those registers;
  - suspend and resume the thread ([Suspending a thread](#suspending-a-thread));
  - single-step it, through `MDSCR_EL1.SS` and the saved `SPSR_EL1.SS`, so it takes a debug fault after one instruction;
  - set and clear hardware breakpoints and watchpoints, which the kernel saves and restores with the thread's registers; how many, and how they are switched, is open ([K70](#k70-hardware-debug-state));
  - set the thread's fault endpoint ([Fault delivery](#fault-delivery)).

**On an address space's capability.**

- With read: read memory at a virtual address; list the mappings as descriptions ([Memory objects and mappings](#memory-objects-and-mappings)).
- With write, also: write memory at a virtual address; list the mappings with their memory-object capabilities.

**Reading and writing memory.** For each page the access covers, the kernel follows [Access to user memory](#access-to-user-memory):

1. it walks the address space's tables in software, and fails with "not resident" if the page isn't mapped resident;
2. it fails with "not RAM" if the mapping's memory object is a device memory object, so it never touches MMIO;
3. for a write, it checks that the mapping has the write right, or that the debugger presented a capability, with the write right, to the memory object mapped there, which is how the private clone is written;
4. for a write to a page shared copy-on-write, it gives the written object a frame of its own from that object's job, or fails with "no memory";
5. it copies through its direct map, and for a write marks the page dirty in its memory object;
6. after a write to a page mapped executable, it cleans the data cache to the point of unification and invalidates the instruction cache for that range.

A read of a page that isn't resident fails, and a debugger can't touch the page itself ([K69](#k69-a-debugger-read-of-a-page-that-isnt-resident)).

### Software breakpoints in a private clone

This section gives the steps behind [0061](../decisions/0061-debugging.md), rule 4. When a Cedar decision allows the debug action with write, the manager:

1. suspends every thread of the process, or stops the process's job when the process has a job of its own ([Job capabilities](#job-capabilities));
2. makes a clone of the code mapping's range of the immutable object, in the process's job ([Copy-on-write clones](#copy-on-write-clones));
3. unmaps the code mapping, and maps the clone in its place, read-only and executable, with the same fetch timeout;
4. resumes the threads;
5. hands the debugger the clone's capability with the write right.

When the debugger detaches, the manager revokes the debugger's copies, restores each thread's fault endpoint, suspends the threads again, maps the immutable object in place of the clone, destroys the clone, and resumes the threads.

Whether the clone covers the whole code mapping is open ([K71](#k71-the-private-clones-extent)). Revoking the debugger's copies doesn't reach memory-object capabilities it got by listing mappings with write ([K42](#k42-capabilities-yielded-by-listing)).

### User crash dumps

This section gives the mechanism behind [0061](../decisions/0061-debugging.md), rule 5. A crash dump is an ELF core file. The fault handler finds every thread of the process through its job, and writes each thread's registers as notes, and the process's resident memory as loadable segments. It writes the dump as an object owned by the process's owner. Writing dumps needs storage and a Cedar decision, so it starts in M4, when the node's PDP runs. Before then, only test builds write dumps, from their own test code. The dump's contents are open ([K72](#k72-crash-dump-contents)).

## Boot hand-off

### What the root server receives

This section gives the mechanism behind [0048](../decisions/0048-kernel-memory-and-address-spaces.md), rule 2, and the item that [0037](../decisions/0037-initial-image-format-and-contents.md), rule 4 left to the kernel specification: how the initial image's memory becomes a memory object.

The kernel makes these boot objects from memory it kept for itself ([Boot memory](#boot-memory)):

- the initial image, the device tree and the boot information, each a resident immutable memory object;
- the kernel interface library's resident immutable memory object ([The kernel interface library](#the-kernel-interface-library));
- the framebuffer's device memory object, beside the framebuffer's kernel object ([0042](../decisions/0042-log-ring-and-panic-path.md), rule 6);
- the seed's frame, which the kernel never maps ([0041](../decisions/0041-boot-abi.md), rule 4);
- the root job;
- the root server's first thread, its IPC buffer, its capability space, its address space, and the page tables the kernel builds to start it. C12 makes the first thread, suspended, with priority and maximum controlled priority 255, and its scheduling context, round-robin with seL4's default boot time slice of 5 ms on the boot core. So the context takes the whole of the boot core's share, which the root server reconfigures as its manifest divides the core ([K13](#k13-the-share-check)). C17 loads the image and builds the rest, and C19 starts it;
- the control capabilities: interrupt control, and one scheduling-control capability for each core.

The root server receives capabilities to all of them, and:

- the rest of usable RAM, as untyped memory capabilities in the root job;
- the MMIO ranges, as device untyped capabilities, except every frame of the interrupt controller (the GICv2 distributor, CPU interface and GICv2m frame; or the GICv3 distributor, redistributors and ITS) and the UART.

Boot objects belong to no job, count against no reservation or limit, and are never destroyed ([0058](../decisions/0058-jobs-and-budgets.md), rule 1).

**The boot capability space (C11).** The kernel builds it in `mm::seal`, before it seals the boot allocator, in pages it takes from that allocator. Its CNodes are boot objects: they are never destroyed, and no untyped capability covers their memory ([Derivation and revocation](#derivation-and-revocation), "Boot objects are never destroyed").

- **The originals page** is one more page of 128 slots that no capability names. It holds the original capability to each boot CNode, each a root of the tree: the root CNode's in slot 0 and the untyped CNodes' in slots 1 to 16. From C12 it also holds the scheduling-control CNode's in slot 17, the first thread's in slot 18 and its scheduling context's in slot 19. The root CNode holds a copy of each, as its child, so deleting or revoking through the root CNode never destroys a boot object.

- **The root CNode** is one page: radix 7, 128 slots. Its capability carries a 50-bit guard of zeros, so a 64-bit capability address is a root index shifted left by 7, then an index in the CNode found there. A root slot itself is named at depth 57.
- **Root slots:**

  | Slots | Hold |
  |---|---|
  | 0 | Nothing |
  | 1 | A copy of the root CNode's capability |
  | 2 | The first thread (C12) |
  | 3 | Kept for the first thread's address space (C17) |
  | 4 | The scheduling-control CNode (C12): one page of 128 slots, whose slot n holds core n's scheduling control, a root of the tree, for each online core |
  | 5 | The first thread's scheduling context, bound to it (C12): one page |
  | 6 | Interrupt control (C13b), a root of the tree: it doesn't copy, as in seL4 ([Interrupt handlers](#interrupt-handlers)) |
  | 7 to 15 | Kept for later boot capabilities: the boot memory objects (C15) and the root job (C16) |
  | 16 to 31 | Copies of the untyped CNodes' capabilities |
  | 32 to 127 | Free for the root server |

- **The untyped CNodes** are 16 one-page CNodes of radix 7, so they hold 2048 untyped capabilities, the most the kernel makes ([Boot memory](#boot-memory)). The kernel takes a fixed 16 pages for them before it divides the rest of RAM into pieces, since taking pages can split the free set into more pieces: a fixed count is what always fits.
- **Each piece gets one untyped capability**, RAM pieces first, then device pieces, each in address order, from slot 0 of the first untyped CNode on. Each is a root of the derivation tree, with no parent, and a watermark of 0. Free RAM untyped memory is zero.
- The boot log reports the number of untyped capabilities. C19 fixes what the root server receives in root slots 2 to 15, and how it learns the layout.

## Model checking

This section gives the properties behind [0068](../decisions/0068-the-fuzzing-and-differential-testing-gate.md), rule 10, for the kernel's concurrent protocols. Each spec is `specs/<name>.tla`, checked with TLC as the call-language specification's [Model checking](call-language.md#model-checking) says, and comes with the chunk whose protocol it models. A spec models the protocol's states and steps, preemption points and interrupts included, not the Rust. The chunk's tests check, on the runs they make, that the code takes only the spec's steps.

- **Scheduling-context donation (C12)**, from [Passive servers and taking a context back](#passive-servers-and-taking-a-context-back):
  - each scheduling context is bound to at most one thread, and a thread runs only on a context bound to it;
  - along a chain of calls, the reply objects lead from the caller to the thread that holds the donated context, and no context is lost or duplicated;
  - when a delivered call that donated the caller's context is canceled, or its deadline passes, the caller gets its context back, and its call ends with "canceled" or "timed out". A server's later reply fails with "no caller", and never reaches the caller;
  - each passive server left without a context along that chain gets one context-withdrawn fault, if it has a timeout endpoint;
  - a long chain followed in bounded batches ends in the same state as one followed at once.

  C12 checks these in `specs/SchedDonation.tla` ([specs/README.md](../../specs/README.md) maps each to its operator):
  - **Two specs, one refinement.** `SchedDonationAtOnce.tla` takes a context back in one atomic step, walk included. `SchedDonation.tla` takes it back at once, then walks the chain one step at a time, interleaved with every other action, as the kernel's batches and preemption points do. TLC checks that the batched spec refines the at-once one, under a mapping that finishes every pending walk at once.
  - **How the walk decides.** Whether a server gets its context-withdrawn fault depends on the server when the walk reaches it: whether it has a timeout endpoint then, and is still without a context. That it gets one is checked by a property written apart from the step that sends it, and that it gets no more than one by another.
  - **Two contexts.** One model has two contexts, so a call that donates nothing, its reply and its cancel are checked, and so is trace validation.
  - **What "the same state" means.** The refinement is checked in a model where the actions that a pending walk would decide differently, had it already passed, aren't enabled on that walk's objects: canceling or timing out a stranded server's wait, and destroying it or its reply objects. That model leaves setting and removing timeout endpoints, and suspend, out entirely, to stay within the budget. The full interleaving, those actions included, is checked against the invariants in the other models.
  - **The code takes only the spec's steps.** `crates/ksched`'s `donation` module is the one implementation, which the kernel runs over its objects. Its host tests write seeded traces of its states, projected onto the spec's state, and TLC checks each trace against the spec's steps (trace validation: Cirstea and others, arXiv 2404.16075). The kernel's in-QEMU donation tests check the same invariants, in ksched's form, after every operation. C12 runs no step checker in the kernel: the kernel runs the same transition code, and its glue to its objects, the store, is checked by those invariants.
  - **Budgets.** `cargo xtask tlc` runs the per-change models and trace validation within a budget of 10 minutes; C12's donation models take about two and a half minutes on 2 workers, and C14's bullet below gives the whole run. `--nightly` adds chains of three, in shards of 60 minutes each ([specs/README.md](../../specs/README.md#running-them)): one model checks the invariants and action properties with destruction, and another liveness without it. Suspend and the setting and removing of timeout endpoints are checked at chains of two only; at chains of three, setting and removing timeout endpoints is still open, since its model would take about 68 minutes on CI's runners.
- **IPC endpoints and eventcounts (C14)**, from [Endpoint operations and messages](#endpoint-operations-and-messages) and [Eventcount operations](#eventcount-operations):
  - a call ends exactly once: with its reply, "canceled", "timed out", "object destroyed" or an error. A reply object answers at most one call;
  - waiting senders and receivers are served in priority order, first come first served within a priority;
  - an eventcount's count never decreases. An advance wakes every waiter whose target is at or below the count, and no other. A wait whose target is already reached returns at once, so no wake-up is lost between reading the count and waiting;
  - a system-call advance that reaches a preemption point adds one exactly once and is never restarted; its remaining wakes go to the work list ([K31](#k31-restarting-an-advance)). A wake batched for an interrupt reaches every waiter whose target the advance reached before the eventcount's pending mark clears;
  - revoking an eventcount capability, or deleting a wait-set entry's copy of it, removes that entry ([0049](../decisions/0049-capability-spaces-rights-and-revocation.md), rule 4; [Derivation and revocation](#derivation-and-revocation)). A wait in progress goes on on the other entries, and ends with an empty mask when none is left ([K08](#k08-removing-a-binding-in-use)).

  C14 checks these in `specs/IpcEndpoint.tla` and `specs/Eventcount.tla`, and extends `specs/SchedDonation.tla` with queued sends and faults and their delivery ([specs/README.md](../../specs/README.md) maps each property to its operator):
  - **Endpoints.** `IpcEndpoint.tla` models every operation, priorities that change while threads are queued, badges released with their sends canceled, and the destruction of endpoints and reply objects, one waiter per step. Every thread runs on its own context there: donation together with queues is checked by `SchedDonation`'s `WithQueue` models.
  - **Eventcounts.** `Eventcount.tla` models direct waits, advances from system calls and from interrupts, the work list's pending mark, cancels, deadlines and destruction, wait sets, and bound eventcounts with passive receivers. An advance from a system call is one step that wakes some of the reached waiters and leaves the rest pending, since the kernel lock is held throughout, and nothing restarts it. So the spec can't show that an advance adds one exactly once: `crates/kipc`'s host test `advance_preempted_queues_rest_once` and the in-QEMU test `ec_many_waiters_preempted` check that. Wait sets and bound eventcounts are checked in separate models, to stay within the budget, and liveness over wait sets in a smaller model of its own, over one eventcount. Trace validation checks steps and invariants, not liveness.
  - **The code takes only the specs' steps.** `crates/kipc`'s `endpoint` and `eventcount` modules are the one implementation, which the kernel runs over its objects. Their host tests write seeded traces, which TLC checks against each spec, as for donation. The eventcount traces draw their targets just ahead of the count, so an advance reaches several waiters at once, and the test fails if the traces stop reaching them ([specs/README.md](../../specs/README.md#trace-validation)).
  - **Budgets.** With C12's models and these, `cargo xtask tlc` takes about three and a quarter minutes on 2 workers, as CI's runners give it, measured on an Apple M-series machine, within its 10 minutes; `--nightly` adds larger constants for each spec, in three shards, each a CI job with its own 60 minutes.
- **The pager protocol (C15)**, from [The pager protocol](#the-pager-protocol) and [Decommit](#decommit):
  - each pending page has at most one request, and at most one carrier until the pager receives it. A page that Read-ahead marks pending has none;
  - every thread waiting on a page resumes after Supply and repeats its access, gets a page-unavailable fault after Fail, is canceled, ends at its fetch timeout ([0056](../decisions/0056-faults-and-page-fetch-deadlines.md)), or does what [K45](#k45-evicting-or-decommitting-a-pending-page) settles for Evict and Decommit. None waits past its fetch timeout;
  - Supply maps nothing, and no writable mapping of a frame being filled outlasts Supply or Fail;
  - a frame is charged to the job that allocated it until its last share is freed, by Fail, Evict, Decommit, a request dropped at a fetch timeout, or the object's destruction, and it is freed once;
  - Evict, Decommit and destruction leave no request, waiter or frame that points at a page that no longer exists, whatever [K45](#k45-evicting-or-decommitting-a-pending-page) settles.
- **Recommended, not required by the gate:** C11's preemptible delete and revoke ([Derivation and revocation](#derivation-and-revocation)). Revoke removes exactly the capability's descendants; an operation stopped at any preemption point and restarted any number of times ends as it would have unstopped; and no capability is left inside a finished object. `crates/kcap`'s host tests check these against a model of the tree on random runs; a spec would check every place a preemption point can stop.

## Open questions

These mechanism questions are open, except those marked settled. Each is settled alongside the prototype of chunks C10 to C16, or of C17 or C70 where it says so, and this note records the answer. A settled question keeps its number, and says where its answer is. A question whose answer would change a guarantee of the records needs an edit to that record instead ([0047](../decisions/0047-the-kernel-follows-sel4.md), rule 5). K12, K61 and K73 are decisions rather than mechanism. K10 and K61 belong to existing backlog entries, D95 and D115. The [design backlog](design-backlog.md#m2-kernel-objects) carries the rest as D150 to D160 under M2, D161 under [M3](design-backlog.md#m3-node-user-space-and-the-entropy-gate) for K12, and D162 under [M6](design-backlog.md#m6-a-console-you-can-log-in-to) for K73. "The third review" means the third review of the M2 records.

### K01. ASID allocation

How does the kernel allocate ASIDs so that no job can exhaust them ([0048](../decisions/0048-kernel-memory-and-address-spaces.md), rule 4)?

- **Settled with C10:** generation rollover, as Linux on arm64 does; see [Address-space layout](#address-space-layout).
- **From:** [Address-space layout](#address-space-layout); the third review. **Backlog:** D150.

### K02. Small kernel records

How does the kernel keep the small, capability-less records it makes on faults (mapping records, page-index nodes, pending marks and frame share counts) in a job's memory? They are small and short-lived, and untyped memory is a watermark allocator, so a job's free memory would fragment.

- **Options:** per-job slab pages, each a page-sized piece retyped into fixed-size records with a free list, returned to the job when empty, which [0047](../decisions/0047-the-kernel-follows-sel4.md), rule 3 would list as a departure from seL4; records reserved inside the object they describe, sized when it is made; or a fixed allowance per address space and memory object, set at creation.
- **Blocks:** C15, C16. C10 makes no small records: its page tables and address spaces are whole pages.
- **From:** [How far the kernel follows seL4](#how-far-the-kernel-follows-sel4); [Untyped memory and kernel records](#untyped-memory-and-kernel-records); [0048](../decisions/0048-kernel-memory-and-address-spaces.md), rule 1; the third review. **Backlog:** D150.

### K03. The index of a job's pieces

Where does the memory for the kernel's per-job index of pieces come from?

- **Options:** slots made from the job's own memory, supplied with the call that gives memory; a header inside each piece; or a fixed-size index in the job object, which caps the number of pieces.
- **Blocks:** C16.
- **From:** [Untyped memory and kernel records](#untyped-memory-and-kernel-records); [0058](../decisions/0058-jobs-and-budgets.md), rule 3; the third review. **Backlog:** D150.

### K04. Piece sizes

Which objects come from page-sized pieces, which from larger ones, and how large are those?

- **Options:** page-sized only, with objects larger than a page (CNodes, runs of page tables) made from a run of contiguous pieces; or a few fixed sizes, such as 4 KiB, 64 KiB and 2 MiB.
- **Blocks:** C16.
- **From:** [0058](../decisions/0058-jobs-and-budgets.md), rule 4. **Backlog:** D150.

### K05. Which pieces a fault uses first

Does the kernel take a fault's memory from a job's reserved pieces before its borrowed ones?

- **Options:** reserved first, so a job borrows only when its reservation is full; borrowed first, so reserved memory stays free for explicit calls; or the fullest piece first, to keep pieces emptiable.
- **Blocks:** C16.
- **From:** [0058](../decisions/0058-jobs-and-budgets.md), rule 6; the third review. **Backlog:** D150.

### K06. Untyped capabilities and fault memory

When a job's manager passes an untyped capability for one of the job's pieces to a process, may the kernel still take fault memory from that piece? What does the process see when the memory server takes an empty piece back?

- **Options:** pieces are either kept for faults or handed out, never both; pieces are shared, and the kernel takes fault memory from any piece's free space; taking a piece back revokes the process's capability to it, and the runtime treats that as "no memory".
- **Blocks:** C16, C17.
- **From:** [0058](../decisions/0058-jobs-and-budgets.md), rules 1 and 3; the project owner's decision that a process holds its job's memory, not its job's capability. **Backlog:** D150.

### K07. Where binding copies live, and object sizes

Which slots do the thread, the wait set and the interrupt handler carry for the capability copies their bindings hold ([Kernel bindings that hold capabilities](#kernel-bindings-that-hold-capabilities)), and so what is each object's size in bytes?

- **Options:** seL4's thread layout, with the fault and timeout endpoints as slots of the thread, plus a slot for the bound eventcount; one slot per wait-set entry; one slot in the handler. Queue links ([Ordered kernel queues](#ordered-kernel-queues)) add to the same sizes.
- **Settled in part with C11:** the mechanism, a derived copy in a slot of the binding object with slot 0 of its slot array kept as the park slot, and the address space's record; see [Kernel bindings that hold capabilities](#kernel-bindings-that-hold-capabilities). The thread's, wait set's and handler's slots and sizes stay open.
- **Settled in part with C12:** the thread is 2 KiB, aligned to its size. Its eight slots are 0 the park slot, 1 its root CNode, 2 its address space, 3 its fault endpoint, 4 its timeout endpoint, 5 its scheduling context, 6 its bound eventcount (C14) and 7 its IPC buffer ([K29](#k29-ipc-buffer-registration-and-capabilities), C14's). Slots 3, 4 and 5 hold bindings, whose role is in their encoding; slots 1 and 2 hold plain copies, which the kernel checks for when it decides where the thread belongs. See [Kernel bindings that hold capabilities](#kernel-bindings-that-hold-capabilities) and [Untyped memory and kernel records](#untyped-memory-and-kernel-records). The wait set's slots and size are C14's, in the next bullet, and the handler's stay with C13b.
- **Settled in part with C14:** an endpoint is 64 bytes: whether its queue holds receivers, the roots of its queue and of its queued senders' badge tree, and its next arrival number. An eventcount is 64 bytes: its count, the root of its waiters' tree, its pending mark with its work-list core, and its work-list links. A wait set is 2^k bytes, k from 7 to 12, aligned to its size: its first half is its slot array, slot 0 the park slot and slot i + 1 the copy of entry i's eventcount, a binding; its second half is a 32-byte header, then entry i's 32-byte queue node. So it holds 2^(k−6) − 1 entries, at most 60 ([K33](#k33-wait-set-size)). A wait-set entry's copy records its set's size, so its unbind step finds the set by rounding its slot's address down. Thread slot 6 holds the bound eventcount's copy, and slot 7 the IPC buffer's ([K29](#k29-ipc-buffer-registration-and-capabilities)), each a binding whose role is in its encoding. A thread's IPC state takes 192 of its 768 kept bytes, at 0x500; its eventcount node is 32-byte aligned, at 0x560, as a wait set's nodes are, so the node's parent word has room for the flags that name its owner. See [Untyped memory and kernel records](#untyped-memory-and-kernel-records). The handler's slot and size stay with C13b.
- **Settled with C13b:** a handler is an entry of 128 bytes, aligned to its size, in the kernel's interrupt table, which it takes at boot ([Interrupt handlers](#interrupt-handlers)). Its first 64 bytes are its slot array: slot 0 the park slot, and slot 1 a plain copy of its bound eventcount, which the interrupt path checks is an eventcount, as seL4 keeps a handler's notification in its slot of the interrupt CNode. Its next 64 bytes are its state: whether it is free, live, dying or dead; its kind (an SPI, an SPI that GICv2m reserves for MSIs, or an LPI); the trigger the hardware took; its target core; whether it is masked until an acknowledge; whether its device's object is gone; what it has logged once; whether a rebind is replacing its eventcount, and a fire recorded meanwhile; and, for an LPI, its device's object, its event ID and its device ID. A handler capability names its entry. The table holds an entry for every SPI below the distributor's lines and for every LPI the kernel takes at boot ([K37](#k37-the-number-of-lpis)). An ITS device's object is 2^n bytes, n from 9 to 12, aligned to its size: a 256-byte header, then the interrupt translation table ([MSI and the GICv3 ITS](#msi-and-the-gicv3-its)).
- **Blocks:** nothing.
- **From:** [0049](../decisions/0049-capability-spaces-rights-and-revocation.md), rule 4; the third review. **Backlog:** D151.

### K08. Removing a binding in use

What happens when a wait-set entry is removed, or its copy revoked, during a wait on the set? And when a passive server's timeout endpoint is removed while it runs on a donated context ([0051](../decisions/0051-scheduling-timers-and-deadlines.md), rule 3)?

- **Options:** for a wait set, the wait continues on the other entries, or returns with an empty mask. For a timeout endpoint, it can't be removed while the thread holds a donated context; or its removal is allowed, and the server's next withdrawal suspends it.
- **Settled in part with C12:** the timeout endpoint's half. Removing a thread's timeout endpoint is always allowed, even while it runs on a donated context. From then on the thread gets no timeout or context-withdrawn faults: a budget that runs out waits for its refill, and a later take-back strands it silently, so it runs again only when something gives it a context. A fault already queued on that endpoint is [K50](#k50-a-fault-in-flight-when-its-endpoint-is-unset)'s.
- **Settled with C14:** the wait set's half. Removing an entry, or deleting its copy by a revocation, during a wait on the set unlinks that entry, and the wait goes on on the other entries. Removing the last linked entry ends the wait at once with an empty mask. Adding an entry during a wait links it, and ends the wait at once if its target is already reached. See [Wait sets](#wait-sets).
- **From:** [0049](../decisions/0049-capability-spaces-rights-and-revocation.md), rule 4; [0053](../decisions/0053-eventcounts.md), rule 4. **Backlog:** D151.

### K09. The capability-table copy under change

The library copies a capability space slot by slot, so the source can change during the copy. Is the copy defined only against a stopped process, as `fork` uses it, or must it tolerate changes? Is a batch call needed?

- **Options:** define it for a stopped source only; or tolerate concurrent change. A batch call in the private ABI waits for measurements.
- C11 needed no answer: the copy is built on Copy, which C11 provides.
- **Blocks:** C17.
- **From:** [Copying a capability table](#copying-a-capability-table); [0049](../decisions/0049-capability-spaces-rights-and-revocation.md), rule 7; [0059](../decisions/0059-the-kernel-interface-library.md), rule 1; the third review. **Backlog:** D159.

### K10. What fork copies

Does the capability-table copy skip or refuse capabilities that can't be derived, and how do binding credentials stay with the parent ([0025](../decisions/0025-twelve-factor-app-contract.md), rule 5; [0012](../decisions/0012-posix-compatibility-layer.md), rule 4)?

- **Options:** skip; or refuse. Either fork leaves credential capabilities behind unless they are passed, or 0025 rule 5 gives way.
- **Blocks:** the POSIX process server, not C10 to C16.
- **From:** [0049](../decisions/0049-capability-spaces-rights-and-revocation.md), rule 7; the third review. **Backlog:** D95, which already asks it. No new entry.

### K11. Telling whether two capabilities name the same object

A server that presents kernel objects it didn't make may receive a second capability to an object it already named. Does the kernel offer a way to tell, so that a server doesn't mint two IDs for one object?

- **Settled with C11:** no such operation, as in seL4; see [Kernel objects and IDs](#kernel-objects-and-ids).
- **From:** [Kernel objects and IDs](#kernel-objects-and-ids); [0050](../decisions/0050-ids-for-kernel-objects.md), Consequences. **Backlog:** D152.

### K12. Naming objects made after the entropy gate but before storage

Objects made after the entropy gate but before storage runs can't take a sequence number from a durably recorded block ([0001](../decisions/0001-object-identifiers.md), rule 4). How are they named? This is a decision, not mechanism.

- **Options:** none named.
- **Blocks:** C19 and naming in M3, not the prototype.
- **From:** [0050](../decisions/0050-ids-for-kernel-objects.md), rule 6. **Backlog:** D161.

### K13. The share check

How does the kernel check a scheduling context against its job's share of a core when the context is configured ([0058](../decisions/0058-jobs-and-budgets.md), rule 8)?

- **Options:** the sum of budget over period for the job's contexts on that core must not pass the job's own; a fixed set of share slots per job; integer arithmetic in microseconds, or in counts.
- **Settled with C12:** the exact sum of budget / period, in microseconds, as a reduced fraction for each job and core, cross-multiplied with the job's share of that core, which is a budget and a period in microseconds as [0058](../decisions/0058-jobs-and-budgets.md), rule 8 sets it; refused as too fine only past a denominator of 2^95. Until C16, every context belongs to the root job, with the whole of each core; C16 replaces that stand-in. See [Scheduling contexts and budgets](#scheduling-contexts-and-budgets).
- **Blocks:** C16.
- **From:** [Scheduling contexts and budgets](#scheduling-contexts-and-budgets); [0051](../decisions/0051-scheduling-timers-and-deadlines.md), rule 1. **Backlog:** D153.

### K14. Who configures scheduling contexts

The root server holds the scheduling-control capabilities, and a process holds untyped memory of its job, not the job's capability. Can a runtime configure contexts for its own threads, within its job's share, without a scheduling-control capability, or must it ask the process manager?

- **Options:** the process manager holds copies of scheduling control and configures every context; or a per-job scheduling-control capability, which the kernel checks against the job's share.
- **Settled with C12:** seL4's per-core scheduling-control capabilities only, with no per-job control. The kernel puts one for each online core in the boot scheduling-control CNode, which root slot 4 names. They copy as in seL4 17.0.0, whose `deriveCap` returns them unchanged, and each copy is a child, so the root server can give the process manager copies and revoke them; more than one holder can configure contexts on one core. Whoever holds core n's control configures any context for core n, and the share check runs against the context's own job, so a runtime asks its manager to configure its contexts. What a runtime needs to make its own threads stays [K64](#k64-what-a-runtime-needs-to-make-its-own-threads), C17's. See [Scheduling contexts and budgets](#scheduling-contexts-and-budgets).
- **Blocks:** C16, C17.
- **From:** [Scheduling contexts and budgets](#scheduling-contexts-and-budgets); [0051](../decisions/0051-scheduling-timers-and-deadlines.md), rule 1; [0058](../decisions/0058-jobs-and-budgets.md), rule 9. **Backlog:** D153.

### K15. The size of a scheduling context

How many refills does a context hold, and so what is its size?

- **Options:** as in seL4, sized by the extra refills chosen when it is configured; or a fixed refill count.
- **Settled with C12:** as in seL4. The size chosen at retype sets how many refills a context holds, and configuring uses two plus the extra refills, refusing more than it holds; see [Scheduling contexts and budgets](#scheduling-contexts-and-budgets). A context is 2^8 to 2^12 bytes: a 192-byte header, then 16-byte refills, so it holds 4, 20, 52, 116 or 244 refills ([Untyped memory and kernel records](#untyped-memory-and-kernel-records)).
- **From:** [Scheduling contexts and budgets](#scheduling-contexts-and-budgets). **Backlog:** D151.

### K16. Priority bands

What is the numeric range of each default band ([0051](../decisions/0051-scheduling-timers-and-deadlines.md), rule 2)? How does whoever starts a shared server learn the highest priority among its callers, so that the server's priority is at least as high?

- **Options:** fixed ranges in this note; or ranges set in the boot manifest.
- **Settled in part with C12:** fixed default ranges, a convention the kernel doesn't enforce: drivers' interrupt threads 192 to 255, pagers and the display path 128 to 191, system servers 64 to 127, applications 0 to 63. A shared server called from a higher band runs at that band's priority, outside its own, as [0051](../decisions/0051-scheduling-timers-and-deadlines.md), rule 3 requires; C19's manifest sets it. How a shared server's starter learns its callers' highest priority stays with C19. See [Priorities and bands](#priorities-and-bands).
- **Blocks:** C19.
- **From:** [Priorities and bands](#priorities-and-bands). **Backlog:** D153.

### K17. Stranded servers' waits

Along a chain of calls C to S1 to S2, S1 may itself be waiting when C's context is taken back: on its call to S2, on a page, on a memory request or on an eventcount. A thread blocked in one wait can't also be sending a fault. What happens to each stranded server's wait, what does the server see when its handler resumes it, and in what order do the context-withdrawn faults go out?

- **Options:** before sending the faults, the kernel cancels each stranded server's own wait, working down the chain: its call to the next server ends as a canceled call, a page wait detaches as in [Waiting for a page](#waiting-for-a-page), and a memory request is withdrawn; the interrupted operation returns "canceled" when the handler resumes the server. Or the waits stay attached, and the handler decides.
- **Settled with C12:** the kernel cancels each stranded server's own wait, and the interrupted operation returns "canceled" when the server next runs. The order is per server: the holder's wait is canceled at the cut, then the walk, from S1 up, cancels each server's onward call and then sends its fault. So cancels and faults interleave; not every wait is canceled before the first fault, since a long chain is walked in batches. C12 built the cancels of its own waits, and C14 those of the endpoint and eventcount waits: a stranded server queued on an endpoint, sending or calling, leaves the queue with nothing delivered; one receiving leaves the endpoint's queue and its bound eventcount's queue; one waiting on an eventcount or a wait set is unlinked from every queue. Each returns "canceled", with the delivered bit clear. A stranded server whose fault was queued has it withdrawn; one whose fault was delivered has it end with no result; either goes on as its fault's kind allows ([Fault delivery](#fault-delivery)). After a fault on the fault endpoint it re-executes the instruction once it holds a context again, and faults again if the cause remains. After a timeout fault it has no context to go on with: the walk sends it a context-withdrawn fault, if it has a timeout endpoint, and it goes on where its budget ran out only once something gives it a context. C15's page wait and C16's memory request fill in theirs at the same seam. See [Passive servers and taking a context back](#passive-servers-and-taking-a-context-back).
- **Blocks:** C15, C16.
- **From:** [Passive servers and taking a context back](#passive-servers-and-taking-a-context-back); [0054](../decisions/0054-ipc-endpoints.md), rule 6; [0056](../decisions/0056-faults-and-page-fetch-deadlines.md), rule 3; the third review. **Backlog:** D154.

### K18. Which core keeps a deadline

A wait's deadline is kept in one core's deadline queue. For a thread with a scheduling context, the natural core is that context's. A passive server waiting to receive has none. Which core keeps its deadline?

- **Options:** the core of the thread's scheduling context, else the core it last ran on; the core of the endpoint's last caller; or one node-wide queue under the lock.
- **Settled with C12:** the core of the context the thread runs on; else, while it lent its own away in a call, its own context's; else the core it last ran on. A deadline stays in that core's tree until its wait ends, even if the context moves to another core meanwhile, so moving a context never walks its callers. See [The timer and deadlines](#the-timer-and-deadlines).
- **From:** [The timer and deadlines](#the-timer-and-deadlines); [0051](../decisions/0051-scheduling-timers-and-deadlines.md), rule 5. **Backlog:** D154.

### K19. Deadline edge cases

What does a blocking call do with a deadline that has already passed when it starts? Does the library round a nanosecond conversion up, so that a deadline is never early? How does the kernel interface encode "no deadline"? May EL0 read the virtual count directly (`CNTKCTL_EL1.EL0VCTEN`), for the library's conversions and `CLOCK_MONOTONIC`? That bit also lets EL0 read the frequency, `CNTFRQ_EL0`; without it, the library learns the frequency some other way. C13a leaves it 0.

- **Options:** return "timed out" at once only if the call would block, or always; round up; a reserved value, or a flag; for the count, let EL0 read `CNTVCT_EL0`, as Linux's vDSO does, or give the time through a system call.
- **Settled with C12:** a deadline already passed returns "timed out" only if the call would block. The library rounds nanosecond-to-count conversions up, so a deadline is never early; C17 builds that. "No deadline" is 0, as in the call header ([0064](../decisions/0064-the-call-header-and-wire-encoding.md), rule 5). EL0 may read `CNTVCT_EL0`, and so `CNTFRQ_EL0`, directly: `CNTKCTL_EL1.EL0VCTEN` is 1, and `EL0PCTEN`, `EL0VTEN`, `EL0PTEN` and `EVNTEN` stay 0. That gives EL0 a fine-grained timer, as Linux does. See [The timer and deadlines](#the-timer-and-deadlines).
- **Blocks:** C17.
- **From:** [The timer and deadlines](#the-timer-and-deadlines); [0051](../decisions/0051-scheduling-timers-and-deadlines.md), rule 5. **Backlog:** D154.

### K20. Deadlines and replies of a suspended thread

While a thread is suspended ([Suspending a thread](#suspending-a-thread)), does its fetch timeout or its call's deadline keep running, and if one passes, when does the thread see the result? How is a reply held for a suspended caller?

- **Options:** deadlines keep running, and their result is held until the thread resumes; or deadlines pause while it is suspended.
- **Settled with C12:** deadlines keep running while a thread is suspended. A wait that ends while it is suspended writes its result into the thread's saved registers at once, and from C14 into its IPC buffer too; the thread sees it when it resumes. "Held" is that state, and nothing else is kept. C14's replies and C15's fetch timeouts follow it. See [Suspending a thread](#suspending-a-thread). C14 built it for messages: a message delivered to a suspended receiver, or a reply to a suspended caller, is written into its saved registers and its IPC buffer at once, and a suspended sender's queued message can still be delivered.
- **Blocks:** C15, C70.
- **From:** [0061](../decisions/0061-debugging.md), rule 3; the third review. **Backlog:** D154.

### K21. Firmware without PSCI

What does the kernel do when asked to reboot or power off and the firmware has no PSCI? [0052](../decisions/0052-smp-bring-up-and-the-kernel-lock.md), rule 1 already rules out spin tables for starting cores.

- **Options:** halt with a log record; or rely on a watchdog driver.
- **Settled with C12:** no `psci` node, a `method` other than `hvc` or `smc`, a `compatible` that names only PSCI 0.1, or `PSCI_VERSION` below 0.2 means no PSCI. The other cores then stay off, with a Warning, and the boot core goes on alone. A reset or power-off request without PSCI writes a log record and a UART line, stops the other cores, and halts. C12 finds PSCI; C72 builds reset and power-off. See [Starting secondary cores](#starting-secondary-cores).
- **Blocks:** C72.
- **From:** [Starting secondary cores](#starting-secondary-cores). **Backlog:** D153.

### K22. Preemption granularity

How many units of work does the kernel do between checks for a pending interrupt?

- **Settled with C11:** seL4's default, 100 units between checks; see [The kernel lock and long operations](#the-kernel-lock-and-long-operations).
- **From:** [The kernel lock and long operations](#the-kernel-lock-and-long-operations); [0052](../decisions/0052-smp-bring-up-and-the-kernel-lock.md), rule 2. **Backlog:** D155.

### K23. How each long operation keeps its progress

For each long operation marked "Open" in [The kernel lock and long operations](#the-kernel-lock-and-long-operations), where is its progress recorded, and how does a restart resume it? Which memory operations need preemption points at all?

- **Options:** to be settled with the prototype, operation by operation. Listings are [K41](#k41-listing-in-pages).
- **Settled in part with C11:** revoke and delete keep their progress in the tree and its zombies, and revoke keeps no state of its own ([Derivation and revocation](#derivation-and-revocation)), and clearing untyped memory keeps it in the untyped capability's watermark, as seL4's `resetUntypedCap` does ([Untyped memory and kernel records](#untyped-memory-and-kernel-records)).
- **Settled in part with C12:** taking a context back along a chain keeps its progress in the reply objects, the walk's cursor on its core's work list and the kernel-wide tree of pending walks; ending the waits whose deadlines passed at one tick keeps it in the per-core deadline tree, and releasing refills in the per-core release tree. A system call stopped at a preemption point is made again from its `SVC` ([The kernel lock and long operations](#the-kernel-lock-and-long-operations)). The other operations stay open, for C14, C15 and C16.
- **Settled in part with C14:** a unit is one waiter node linked or unlinked, with a wake's constant bookkeeping in its base unit, so waking a waiter on a wait set costs as many units as nodes it unlinks. A deletion step counts the waits it ends the same way: a thread's zombie its own wait's and, for the donated call it serves, its holder's; a reply object's or a context's take-back its holder's. Each of `kcap`'s deletion hooks reports its units, and the step adds them. Canceling the sends queued under a badge keeps its progress in the endpoint's badge tree: each unit takes the first sender with that badge out, so a restart finds the next. It is invoked on the badged capability being released, as seL4's `cancelBadgedSends` is, so it needs all four rights. Waking many waiters on an eventcount keeps its progress in the waiters' tree and the eventcount's pending mark ([K31](#k31-restarting-an-advance)). Destroying an endpoint or an eventcount that has waiters keeps it in the object's own queue, behind its zombie: each step of the deletion releases one waiter ([Derivation and revocation](#derivation-and-revocation)). Destroying a wait set ends its wait when its zombie is made, then clears its entry slots as any zombie does. Every operation that deletes a capability, such as removing a wait-set entry, unbinding an eventcount, or replacing an IPC buffer, a thread's endpoints or its address space, deletes it first, with the deletion's budget, as seL4's `invokeTCB_ThreadControl` does, and a system call is made again from its `SVC` at a preemption point. Setting a thread's endpoints or address space has no trap call until C17; the kernel's own callers run it to the end, and tell it which calls are restarts. The word waits' wakes and the memory operations stay open, for C15 and C16. Two points stay open for C17, whose system call is the first to reach thread configuration: how the call learns that it is made again from its `SVC`, since moving the PC back records nothing and a mark kept for it mustn't outlive a write of the thread's registers, a cancel or any other entry; and whether to finish, as work with no caller on the core's work list ([K24](#k24-batches-of-interrupt-work)), what a thread's deletion of its own root leaves when a preemption point stops it after the thread was stopped ([The kernel lock and long operations](#the-kernel-lock-and-long-operations)).
- **Blocks:** C15, C16, C17.
- **From:** [0052](../decisions/0052-smp-bring-up-and-the-kernel-lock.md), rule 2; [0057](../decisions/0057-memory-objects-and-the-pager-protocol.md), rules 4 and 8; [0058](../decisions/0058-jobs-and-budgets.md), rules 9 and 10; the third review; the project owner's decision to add decommit. **Backlog:** D155.

### K24. Batches of interrupt work

Work started from an interrupt runs in bounded batches: interrupt advances, deadline expiries at one tick, and a take-back after a deadline passes. How large is one batch, and where does each core keep its list of pending work, needing no memory beyond the objects themselves?

- **Options:** a fixed batch size, or a time-bounded batch, tuned per platform; an intrusive list per core, linked through the objects with pending work.
- **Constraint from C13a:** the pending check, `ISR_EL1.I`, doesn't see an interrupt of the same priority before the active one's end, so a batch that relies on preemption points must run after the end of interrupt ([The kernel's interrupt controller](#the-kernels-interrupt-controller)). This constrains K24; it doesn't answer it.
- **Settled with C12:** a fixed batch of 100 units, drawn in turn from each core's release tree, deadline tree and work list, an intrusive list through the objects with pending work, after the end of interrupt, with the kernel lock given up between batches; see [The kernel lock and long operations](#the-kernel-lock-and-long-operations). C13b and C14 add eventcounts to the work list.
- **Settled with C14:** eventcounts on the work list. An eventcount with waiters still to wake is on the work list of the core that first queued it, at most once, marked pending; a later advance on another core only sets the mark, and leaves it there. A unit wakes one waiter, and costs as many units as waiter nodes it unlinks: 1, or up to 60 for a wait set's waiter, with its constant bookkeeping (an endpoint queue, a deadline) in that base unit; a deadline's unit costs what ending its wait does, and a walk's step 1 and the onward call it ends. A batch runs a unit only if its cost fits in what is left of the batch, so a batch never passes 100 units. A batch holds more than any unit costs, so its first source always runs, and since the first source moves on each batch, every source with work runs at least once in every three batches, and in every batch while the units ahead of it leave room. Each unit takes the list's first item and moves it to the back, so walks and eventcounts share the units in turn, and concurrent walks interleave a step at a time. An advance for an interrupt only advances the count and queues the eventcount; C13b calls it. Destroying an eventcount takes it off its list before its memory is freed. See [The kernel lock and long operations](#the-kernel-lock-and-long-operations).
- **Settled with C13b:** interrupt advances. When a bound handler's interrupt fires, the kernel calls C14's advance for an interrupt from `irq::handle`, before the end of interrupt and after it has masked a level-triggered interrupt. The count goes up by one at once, and the eventcount goes on the work list of the core that took the interrupt, the handler's target core, unless it is on a list already. Its wakes run in that core's batches on the exit path, after the end of interrupt. An advance that finds the count at its maximum is logged once per handler and changes nothing ([0053](../decisions/0053-eventcounts.md), rule 3). A level-triggered interrupt stays masked until it is acknowledged. A fire recorded while a rebind replaced the eventcount advances the new one once, the same way, when the rebind ends, on the work list of the core that made the call ([Interrupt handlers](#interrupt-handlers)). Every caller of `irq::handle` holds the kernel lock: the entry from EL0 and the idle loop take it first.
- **Blocks:** nothing.
- **From:** [The kernel lock and long operations](#the-kernel-lock-and-long-operations); [0052](../decisions/0052-smp-bring-up-and-the-kernel-lock.md), rule 2; [0053](../decisions/0053-eventcounts.md), rules 2 and 8; the third review. **Backlog:** D155.

### K25. Ordered-queue structures

Which structures meet [0052](../decisions/0052-smp-bring-up-and-the-kernel-lock.md), rule 2's bound for the endpoint, release, deadline, eventcount-target and word-waiter queues ([Ordered kernel queues](#ordered-kernel-queues))?

- **Options:** for endpoint queues, an intrusive balanced tree keyed by priority and arrival, or a list for each priority with a bitmap, which costs a 256-entry table in every endpoint; for the release and deadline queues, an intrusive balanced tree, a pairing heap or a timer wheel; for eventcount waiters, an intrusive tree keyed by target, linked through the thread and the wait-set entries; for word waiters, a tree in each memory object keyed by offset. Each choice sets part of a thread's, an endpoint's, a wait set's and a memory object's size.
- **Settled in part with C12:** the release and deadline queues are intrusive red-black trees, worst-case logarithmic, keyed by count and address; see [Ordered kernel queues](#ordered-kernel-queues). The endpoint, eventcount-target and word-waiter queues stay open, for C14 and C15.
- **Settled in part with C14:** an endpoint's queue is an intrusive red-black tree linked through the waiting threads, keyed by priority, highest first, then by the endpoint's arrival number, which never wraps. A thread whose priority changes while queued leaves both of its trees and rejoins them as a new arrival, as seL4's `reorderEP` does. Queued senders are also linked in a second tree keyed by badge, then arrival, for canceling a badge's sends. An eventcount's waiters are a tree keyed by target, then by the node's address, linked through a node in the thread (a direct wait, or a bound eventcount's receive) or in a wait-set entry. See [Ordered kernel queues](#ordered-kernel-queues). The word-waiter queues stay open, for C15.
- **Blocks:** C15.
- **From:** [0053](../decisions/0053-eventcounts.md), rule 2; [0054](../decisions/0054-ipc-endpoints.md), rule 1; the third review. **Backlog:** D155.

### K26. SGI numbers

Which software-generated interrupts does the kernel use for rescheduling, remote calls and the panic stop?

- **Settled with C13a:** seL4's numbers, SGI 0 for remote calls and SGI 1 for rescheduling, and SGI 2 for the panic stop, all in the non-secure range 0 to 7; see [Cross-core signals and TLB maintenance](#cross-core-signals-and-tlb-maintenance).
- **From:** [Cross-core signals and TLB maintenance](#cross-core-signals-and-tlb-maintenance); [0052](../decisions/0052-smp-bring-up-and-the-kernel-lock.md), rule 4. **Backlog:** D153.

### K27. Stopping a core that has interrupts masked

Should the panic stop use GICv3 interrupt priorities as a pseudo-NMI, so that it reaches a core running in the kernel before its next preemption point? A GICv2 has no such means.

- **Settled with C13a:** no pseudo-NMI. The stop relies on preemption points and exits, on GICv2 and GICv3 alike, as [0052](../decisions/0052-smp-bring-up-and-the-kernel-lock.md), rule 2 bounds them; see [Cross-core signals and TLB maintenance](#cross-core-signals-and-tlb-maintenance). A pseudo-NMI can come later as an edit to this note, with C78 or C81.
- **From:** [Cross-core signals and TLB maintenance](#cross-core-signals-and-tlb-maintenance); [0052](../decisions/0052-smp-bring-up-and-the-kernel-lock.md), rule 4. **Backlog:** D153.

### K28. Message and buffer layout

What is the message info word's exact layout, and what is the IPC buffer's layout with three receive-slot entries? Does the library write the four register words into the first 32 octets of the buffer's message area, or keep a separate 32-octet header area beside a view of the buffer? All are part of the private ABI ([0059](../decisions/0059-the-kernel-interface-library.md), rule 2). Already decided: four words travel in registers, the length is in octets from 0 to 960, and the decoder sees one octet string ([0064](../decisions/0064-the-call-header-and-wire-encoding.md), rule 2; [Endpoint operations and messages](#endpoint-operations-and-messages)).

- **Options:** seL4's AArch64 layout, with its message info word giving octets, and its buffer extended to three receive slots; the register words in the buffer, or beside it.
- **Settled in part with C14:** seL4's AArch64 layout, with lengths in octets. C14 settles the registers, the info word and the buffer, and C17 adopts them as part of the private ABI, with the call numbers and the entry, which stay C17's.
  - **Registers in:** x0 the capability the operation is on (the endpoint, eventcount, wait set or thread; for cancel badged sends, the badged endpoint capability); x7 the deadline, 0 for none, for every operation that waits. The endpoint operations take x1 the message info word, x2 to x5 words 0 to 3, and x6 the reply object, for every operation that takes one (receive, reply, and reply and receive). The other operations take their arguments in x1 to x3: an eventcount wait its target in x1; a wait-set add the entry's index, the eventcount and the target in x1 to x3, and a remove the index in x1; binding a thread's eventcount the eventcount in x1; registering an IPC buffer the frame in x1 and the address in x2, 0 to unregister. The test build passes the call number in x8; C17 chooses its own register. C17 may also make a plain reply seL4 MCS's send on the reply capability, with x0 the reply object.
  - **Registers out:** x0 the status, with bit 8 set when a call that ended "canceled", "timed out" or "object destroyed" had been delivered ([K30](#k30-results-and-error-names)); x1 the info word; x2 to x5 words 0 to 3, zero past the length; x6 the sender's badge, 0 for a reply, or for a bound eventcount's advance, the count. An eventcount's advance, read and wait return the count in x1, and a wait set's wait its mask, only when the status is ok: a refused call, and a wait that ends canceled, timed out or destroyed, leave x1 as the caller passed it.
  - **The info word:** bits 0 to 9 the length in octets, 0 to 960; bits 10 and 11 the number of capabilities, 0 to 3 (on receive, how many were transferred); bits 12 to 14 the unwrapped mask (receive only); bit 15 set when a receive reports a bound eventcount's advance (receive only), with length 0; bits 16 to 63 a 48-bit label, copied unchanged, as seL4 copies its label. The kernel's own messages carry label 0. A send whose length is over 960, or with a receive-only bit set, fails with "invalid argument", and nothing is sent; seL4 clamps instead.
  - **The IPC buffer** is one page, page-aligned:

    | Offset | Octets | Contents |
    |---|---|---|
    | 0x000 | 960 | The message area. Octets 0 to 31 mirror the register words: the library writes and reads them, and the kernel never does. Octets 32 to 959 are words 4 to 119, which the kernel copies a word at a time |
    | 0x3C0 | 8 | Kept for the library, and never touched by the kernel (seL4's `userData`) |
    | 0x3C8 | 24 | The addresses of up to three capabilities to send |
    | 0x3E0 | 24 | The badges of unwrapped capabilities, at their positions; zero elsewhere. Every message, reply or fault received into the buffer writes all three, with or without capabilities; a bound eventcount's advance writes no buffer word |
    | 0x3F8 | 72 | Three receive slots, each a CNode's address, an index and a depth, as seL4's `receiveCNode`, `receiveIndex` and `receiveDepth`. A depth of 0 or over 64, or an index with bits at or above its depth, names no slot and ends the list |
    | 0x440 | 3008 | Kept, zero |
  - **Reading the buffer.** Each word the kernel interprets is read once, with a volatile load, into kernel memory before any check, since other threads of the address space may write the page at the same time. A depth is checked as a 64-bit value before it is narrowed.
  - **Copying.** Words 4 and up are copied only when both threads have buffers; otherwise the message is cut to its first 32 octets, and the length says so, as seL4 copies only its message registers without a buffer. Octets past the length in the last word are copied as they are, the sender's own. Capabilities move only when both have buffers. If any of the sender's capability addresses fails to resolve, the message is delivered with no capabilities, as seL4's `lookupExtraCaps` failure does.
- **Blocks:** C17.
- **From:** [Endpoint operations and messages](#endpoint-operations-and-messages); [IPC buffers](#ipc-buffers); [0054](../decisions/0054-ipc-endpoints.md), rules 3 and 7; [0064](../decisions/0064-the-call-header-and-wire-encoding.md), rule 2. **Backlog:** D156.

### K29. IPC buffer registration and capabilities

Registration names an address, so no capability to the buffer's memory object is presented. Should the thread hold a copy of one, as seL4's `tcbBuffer` holds a frame capability?

- **Options:** registration also presents the memory object's capability, the thread keeps a copy, and revoking it unregisters the buffer; or the thread holds none, and only destroying the object or ending its job unregisters it.
- C12 needed no answer, and keeps thread slot 7 for it, so the answer can be a binding. Its owner is C14, whose IPC buffers these are.
- **Settled with C14:** registration presents the capability that backs the buffer's page, with the write right, and the thread keeps a copy of it in slot 7, a binding with the IPC-buffer role, as seL4's `tcbBuffer` holds a frame capability. Revoking or deleting that copy unregisters the buffer, and so does destroying the thread. Destroying the buffer's memory, or ending its job, revokes the copy first, since it descends from the memory's capability, so the kernel never writes to a freed frame, and needs no list of the threads whose buffers are pages of an object. Until C15 the capability is a frame's: the walk must find the page mapped writable at EL0 at the address, inside that frame, in RAM. A page outside the frame fails with "invalid argument", as do a misaligned address and a frame capability at the deepest level; the other errors are in [IPC buffers](#ipc-buffers). From C15 it is the memory object's, and registration also pins the page in the object's page tracking, so eviction, decommit and reclaim skip it. Until C16 every buffer is the root job's, so the job check passes. Replacing a registered buffer deletes the old copy first, and is made again at a preemption point. See [IPC buffers](#ipc-buffers).
- **From:** [IPC buffers](#ipc-buffers); [0054](../decisions/0054-ipc-endpoints.md), rule 3; [0049](../decisions/0049-capability-spaces-rights-and-revocation.md), rule 4. **Backlog:** D151.

### K30. Results and error names

What does a waiter return when its eventcount, its word's memory object or its endpoint is destroyed? What are the names of the errors "not resident", "not RAM", "misaligned", "no mapping", "count at maximum", "no memory" and "no caller"?

- **Options:** one "object destroyed" result for every wait; or seL4's restart, which makes the thread find a missing capability.
- **Settled in part with C14:** one result, "object destroyed", ends every IPC, eventcount and wait-set wait whose object is destroyed: an endpoint's queued sends, calls and receives, an eventcount's direct waiters whose target the count hasn't reached (those it has reached get the count, as a wake does), a wait set's waiter, a receive whose reply object is destroyed, a donated call whose server thread is destroyed, and any call whose reply object is destroyed (the last two ended "canceled" in C12). What a word waiter returns when its memory object is destroyed stays with C15 ([Word waits](#word-waits)). A call's result says whether it had been delivered, so the runtime reports a call whose server or reply object was destroyed as indeterminate, and one whose endpoint was destroyed before delivery as unreachable ([Kernel results](call-language.md#kernel-results)). A fault, queued or delivered, ends with no result however it ends; a queued fault's endpoint is never destroyed under it, since deleting the thread's own copy of the endpoint runs its unbind step first, which withdraws the fault ([K50](#k50-a-fault-in-flight-when-its-endpoint-is-unset)). Sends canceled under a released badge are restarted, as in seL4: the thread makes its call again, and finds its capability revoked.
- **The kernel's internal names** for C14's results: the wait outcomes `canceled`, `timed_out` and `object_destroyed`; and the errors, each refused at once with nothing changed, `invalid_capability`, `wrong_kind`, `missing_right`, `invalid_argument`, `busy`, `no_caller`, `not_holder`, `count_at_maximum`, `not_mapped` (registering a buffer at an unmapped address) and `not_ram`. C13b adds `unavailable`: the requester ID's host bridge names no MSI controller, or one the kernel doesn't drive; or the ITS isn't set up yet (before `its_setup`), has failed, or has no vector free ([K35](#k35-naming-a-device-for-msi), [K39](#k39-waiting-for-the-its)). It is the one error that can come after a change: those cases are refused at once with nothing changed, but after a wait for the ITS that fails, the ITS has failed, and a request leaves its device object in its first destination slot, a setup its tables in their slots, or an acknowledge its LPI handler unmasked in the property table, which the failed ITS never reads, as K39 says. Their meanings are in `crates/kipc`'s `msg::Status`. C17 declares them as typed errors of each `aspis.kernel.*` interface's IDL ([0065](../decisions/0065-typed-errors-and-minor-versions-on-the-wire.md), rule 8), gives them their numbers in the private ABI, and may rename them. C15 settles the word waits' errors and their names, among them "not resident", "misaligned" and "no memory".
- **Blocks:** C15, C17.
- **From:** [0053](../decisions/0053-eventcounts.md), rules 3 and 6; [0054](../decisions/0054-ipc-endpoints.md), rule 6; the third review. **Backlog:** D156.

### K31. Restarting an advance

A system-call advance that stops at a preemption point has already changed the count, so a restart that re-executes the call would add one twice. How does a restart avoid that?

- **Options:** the call returns once the count has changed, and the remaining wakes continue as an interrupt advance's batches do; or the eventcount records the pending wake, and a restarted call finishes it without adding again.
- **Settled with C14:** the call returns once the count has changed. It wakes waiters itself, each wake costing the units it unlinks, until a preemption point finds an interrupt pending; then it marks the eventcount pending, puts it on its core's work list unless it is on one already, and returns the count. The rest wake in batches, as an interrupt advance's do ([K24](#k24-batches-of-interrupt-work)). A system-call advance is never restarted, so it adds one exactly once. See [Eventcount operations](#eventcount-operations).
- **From:** [Eventcount operations](#eventcount-operations); [0053](../decisions/0053-eventcounts.md), rule 2. **Backlog:** D155.

### K32. Rights on wait sets

Which rights on a wait set allow adding and removing entries, and which allow waiting?

- **Options:** write to change entries and read to wait; or write for both.
- C11 needed no answer: it makes no wait sets.
- **Settled with C14:** the write right adds and removes entries; the read right waits. Adding an entry also needs the read right on its eventcount ([0053](../decisions/0053-eventcounts.md), rule 4). See [Wait sets](#wait-sets).
- **From:** [Rights by object type](#rights-by-object-type); [0049](../decisions/0049-capability-spaces-rights-and-revocation.md), rule 2; [0053](../decisions/0053-eventcounts.md), rule 4. **Backlog:** D152.

### K33. Wait-set size

Does every wait set hold 60 entries, or can it be made smaller, and what does each size cost in bytes?

- **Options:** one size of 60 entries; or a number of entries up to 60, chosen when the wait set is made.
- **Settled with C14:** the size is chosen at retype, as a CNode's or a scheduling context's is: 2^k bytes, k from 7 to 12, holding 2^(k−6) − 1 entries, at most 60. So 128 bytes hold 1 entry, 256 hold 3, 512 hold 7, 1 KiB 15, 2 KiB 31 and 4 KiB 60, and a job pays only for the entries it asks for ([K07](#k07-where-binding-copies-live-and-object-sizes)).
- **From:** [Wait sets](#wait-sets); [0053](../decisions/0053-eventcounts.md), rule 4. **Backlog:** D151.

### K34. Where word-wait queues live

The kernel has no heap. Where do the queues keyed by memory object and offset live?

- **Options:** in the memory object's page tracking, charged to its job; or a fixed-size hash table the kernel takes at boot, with the queue links in each waiting thread.
- **Blocks:** C15.
- **From:** [Word waits](#word-waits); [0053](../decisions/0053-eventcounts.md), rule 6. **Backlog:** D155.

### K35. Naming a device for MSI

How does an MSI request name the device, and is holding the interrupt control capability enough to claim any device's MSIs?

- **Options:** by its ITS device ID; by its PCIe requester ID; or by a capability to the device's PCIe function.
- **Settled in part with C13b:** a request names the device by its PCIe requester ID: segment, bus, device and function. A host bridge is an enabled node with `device_type` "pci" whose parent isn't one, as Linux tells a host bridge from the root ports and PCI-to-PCI bridges below it, such as the Pi 4's `pci@0,0`. The kernel finds the host bridge whose `linux,pci-domain` is the segment (0 when the tree has one host bridge and no domain, counting a bridge it refused as malformed, so a refused bridge never lets another take its segment) and whose `bus-range` holds the bus. It translates the requester ID through that bridge's `msi-map`, under its `msi-map-mask`, into an MSI controller and a device ID, as Linux's `of_map_id` does, refusing as it does an empty `msi-map` and an entry whose base has bits outside a given `msi-map-mask` (with none, as in Linux, no base is refused, and the 16-bit requester ID is matched whole), or uses the requester ID itself under `msi-parent`. The controller must be one of the kernel's GICv2m frames or its ITS, and an ITS device ID must be below the device table's entry count. A requester ID that no host bridge serves, or that its bridge's `msi-map` doesn't map, fails "invalid argument". One whose bridge names no MSI controller, with neither `msi-map` nor `msi-parent`, as QEMU's with a GICv3 and no ITS, fails "unavailable", as does one that its bridge maps to an MSI controller the kernel doesn't drive, such as the BCM2711's own (C63), a GICv2m frame left unused, or a second ITS. `kirq::msi::route` decides it. User space never sees an ITS device ID. GICv2m ignores the device ID, and takes the same request. In C13b, holding the interrupt control capability is enough to claim any device's MSIs, as it is for any SPI. Narrowing that authority to one device stays with C20 ([0055](../decisions/0055-interrupt-objects.md), rule 4). C65 reads the same translation from ACPI's IORT.
- **Blocks:** C20 (the authority half).
- **From:** [MSI and the GICv3 ITS](#msi-and-the-gicv3-its); [0055](../decisions/0055-interrupt-objects.md), rule 4. **Backlog:** D157.

### K36. Interrupt targets

Which core does an SPI or an LPI target when its handler is made, and can a holder move it later?

- **Options:** name the core when the handler is made, as seL4's `GetTriggerCore` does; and allow retargeting through the handler, or not.
- **Settled with C13b:** as in seL4, the core is named when the handler is made, as `seL4_IRQControl_GetTriggerCore` names it. It must be a core in the core table that has started. A request for MSIs names a set of cores, and vector i targets the (i mod k)-th of its k cores. A handler's core can't change: to move an interrupt, its holder deletes the handler and makes a new one. An SPI targets its core through `GICD_ITARGETSR` (GICv2), read back, or `GICD_IROUTER` (GICv3). An LPI targets it through that core's collection ([MSI and the GICv3 ITS](#msi-and-the-gicv3-its)).
- **Blocks:** nothing.
- **From:** [Interrupt handlers](#interrupt-handlers); [0055](../decisions/0055-interrupt-objects.md), rules 1 and 4. **Backlog:** D157.

### K37. The number of LPIs

How does the kernel choose the number of LPIs at boot?

- **Options:** a fixed default; a kernel argument ([0041](../decisions/0041-boot-abi.md), rule 5); or a number derived from the PCIe devices the device tree or ACPI describes. Each is bounded by `GICD_TYPER.IDbits`.
- **Settled with C13b:** a fixed number, 8192 LPIs, INTIDs 8192 to 16383, so the LPI tables use 14 ID bits. The kernel takes them only when there is an ITS it can use, `GICD_TYPER.LPIS` is set, the GIC allows that many, and every core's redistributor has `GICR_TYPER.PLPIS`, which the kernel checks for every core in the core table at boot. The GIC allows the minimum of 2^(`IDbits` + 1) − 8192 and, where `num_LPIs` is nonzero, 2^(`num_LPIs` + 1). Otherwise the kernel takes none, logs a notice, and MSIs through the ITS are unavailable. The architecture makes `IDbits` at least 13 whenever `LPIS` is set, so a GIC that allows fewer is out of spec. A redistributor that keeps LPIs enabled from before the kernel stops the boot before the seal ([The ITS at boot](#msi-and-the-gicv3-its)). A core whose redistributor won't enable them, or has them enabled again at its setup, turns the ITS off too, since its tables can't be trusted or replaced. There is no kernel argument yet. One would change the grammar of [0041](../decisions/0041-boot-abi.md), rule 5, `crates/kargs` and its fuzz targets, so it waits until a node needs more LPIs.
- **Blocks:** nothing.
- **From:** [MSI and the GICv3 ITS](#msi-and-the-gicv3-its); [0055](../decisions/0055-interrupt-objects.md), rule 4. **Backlog:** D157.

### K38. ITS table sizes

What are the sizes of the command queue and of the device and collection tables, and is the device table flat or two-level (`GITS_BASER<n>.Indirect`)?

- **Options:** flat, or two-level. A collection table may be unneeded where `GITS_TYPER.HCC` covers every core.
- **Settled with C13b.** `GITS_TYPER`'s `Devbits`, `ID_bits`, `CIDbits` and `ITT_entry_size` each hold the count less one (IHI 0069). So the bounds below add one to each field, as `kirq::its::Typer` decodes them; with `CIL` clear the collection ID has 16 bits.
  - **The device table is flat.** It holds an entry for each device ID up to the largest that the host bridges' `msi-map` or `msi-parent` can give for this ITS, capped at 2^(`Devbits` + 1). Its entry size is `GITS_BASER<n>.Entry_Size`. It is rounded up to a power of two of whole ITS pages. The kernel records the entry count and refuses an MSI request whose device ID isn't below it, so a command never names a device past the table.
  - **Page sizes.** At boot, with the ITS disabled, the kernel probes on its own each base register it uses, the device table's and, where one is made, the collection table's: 64 KiB, then 16 KiB, then 4 KiB, as Linux does. The two may differ.
  - **A bound.** The kernel refuses a device table larger than 2 MiB, or than the 256 pages that `GITS_BASER.Size` counts. MSIs through the ITS are then unavailable, with a notice, and two-level tables are left for when a node needs them. On QEMU `virt` the table is 65,536 entries of 8 bytes: 512 KiB.
  - **The command queue** is 64 KiB, 2048 commands, as Linux uses.
  - **The collection table** is one page of the collection base register's page size, made only where `GITS_TYPER.HCC` is below the number of cores. Each core's collection is its index in the core table, below 2^(`CIDbits` + 1) where `CIL` is set, else below 2^16; a core past that bound fails the setup, as K39 says. QEMU's `HCC` is 0, so it has one.
  - **The size the root server must supply.** A setup lays the tables it makes in one piece of untyped memory, each aligned to its size, from the largest down. A setup whose piece is too small, from its watermark, for the tables not made yet fails "invalid argument" before it makes any, with the size in bits they need in x1, so the root server learns it from the first refusal: 20 on QEMU. Only the first retype's reset can stop a setup, before any table is made, so the call made again may present any piece: holding a stopped setup to its first piece would let a retype from that piece before the restart leave the setup half made, with no call that could finish it.
  - **A device's table** holds 2^m events, the request's count rounded up to a power of two and at least 2, since `MAPD`'s size field is the number of event ID bits less one, and m is at most `ID_bits` + 1. Each entry is `ITT_entry_size` + 1 bytes. A request asks for at most 64 MSIs, and through the ITS a device has one request at a time. GICv2m keeps no device state, so it doesn't limit a device to one ([MSI and the GICv3 ITS](#msi-and-the-gicv3-its)).
- **Blocks:** nothing.
- **From:** [MSI and the GICv3 ITS](#msi-and-the-gicv3-its); [0055](../decisions/0055-interrupt-objects.md), rule 4. **Backlog:** D157.

### K39. Waiting for the ITS

The kernel polls `GITS_CREADR` under the lock. What bounds that wait, and what does the kernel do if the ITS stalls or reports a command error?

- **Options:** panic; log and fail the operation; or disable MSIs.
- **Settled with C13b:**
  - **The wait.** A spin with a fixed bound, 2^20 reads of `GITS_CREADR`, the bound of the RWP waits ([The kernel's interrupt controller](#the-kernels-interrupt-controller)), until it has passed the batch's last `SYNC`.
  - **A failure** is the spin running out or `GITS_CREADR.Stalled` set; or, at setup, a base register that doesn't take its table, a redistributor that `MAPC` can't name, or a core whose collection ID is past `CIDbits` ([K38](#k38-its-table-sizes)). The kernel logs it as an Error, naming the command, and fails the operation "unavailable". It marks the ITS failed, clears `GITS_CTLR.Enabled`, and waits, with the same bound, for `GITS_CTLR.Quiescent`. A quiescent, disabled ITS reads no table and translates no write.
  - **After a failure** every MSI operation through the ITS fails "unavailable" at once, without commands: a request, a setup, and an acknowledge of an LPI handler. An acknowledge whose own wait fails has already cleared its handler's mask and enabled its property byte, which the failed ITS never reads ([K30](#k30-results-and-error-names)). LPI handlers stay live and deliver nothing, since the ITS translates nothing. Deleting an LPI handler, or a device's object, succeeds without commands. The failure lasts until the node stops.
  - **An ITS that won't quiesce** would read memory the kernel can't then free safely ([0055](../decisions/0055-interrupt-objects.md), rule 4), so the kernel panics, naming the ITS, after a failure as at boot ([MSI and the GICv3 ITS](#msi-and-the-gicv3-its)). A device's object is freed only once the ITS is quiescent, so no undeletable object is left in a user's capability space.
  - **These are waits on the kernel's own hardware**, as the RWP waits are, so they keep [0047](../decisions/0047-the-kernel-follows-sel4.md), rule 4. The test build can make any later wait fail, so the in-QEMU tests show the whole path, a request's undoing at its first wait and at its second, after its entries went live, and it can then restore the ITS. A restore can also find every base register reading back non-shareable, so the tests run the non-coherent path, which QEMU, reading back what was written, never takes.
- **Blocks:** nothing.
- **From:** [MSI and the GICv3 ITS](#msi-and-the-gicv3-its); [0055](../decisions/0055-interrupt-objects.md), rule 4. **Backlog:** D157.

### K40. A revocation that meets an ITS table

A revocation that reaches the ITS's command queue, device table or collection table must leave it in place ([0049](../decisions/0049-capability-spaces-rights-and-revocation.md), rule 4; [0055](../decisions/0055-interrupt-objects.md), rule 4). How does it report that?

- **Options:** the revocation deletes everything else, leaves those slots as children, and returns a result that names them; it refuses before it deletes anything; the memory that holds them can't be revoked at all once the ITS is enabled; or the kernel takes them over from the root job when it enables the ITS.
- C11 needed no answer. C13b put the exception in revoke, which steps past these tables, rather than in an object's destruction step, which no deletion reaches ([Derivation and revocation](#derivation-and-revocation)).
- **Settled with C13b:** the kernel keeps the shared tables' capabilities itself. When the root server sets the ITS up, the kernel retypes the command queue, the device table and the collection table from the untyped capability it presents, and puts their capabilities in slots of the interrupt table's header page, which no capability names, as children of that untyped capability. They can't be copied or moved, and no lookup names them, so no deletion can reach them directly. A revocation that reaches them, of that untyped capability or of any ancestor, deletes every other descendant, leaves them in place, and succeeds, reporting the number it left (in x1, through the test build's trap; C17's revoke result carries it). They stay among the descendants of that untyped capability, or, once it is gone, of its nearest surviving ancestor, so no piece that holds them is ever reset and their memory is never retyped while the ITS uses them. When no ancestor is left they descend from no capability, so no untyped capability covers their memory. They belong to the root job, which never ends, and they last until the node stops. The cost: memory freed below the watermark of the piece that holds them, and of every ancestor they come to descend from, can't be reused until then. So the root server should present a piece of exactly the size it is told, made for the tables alone (C19).
  - **Why not take the memory over.** Consuming the untyped capability takes it out of the tree. A child of another untyped capability then leaves its parent with no children, or with none once a revocation has run, and the parent's next retype would reset the piece under the ITS. Taking a capability over is sound only for a root of the tree, and boot pieces are the largest that fit, far beyond the 640 KiB or so the tables need. A refusal of the whole revocation would leave the root server unable to revoke the rest of its memory.
- **Blocks:** nothing.
- **From:** [Derivation and revocation](#derivation-and-revocation); [MSI and the GICv3 ITS](#msi-and-the-gicv3-its); the third review. **Backlog:** D157.

### K41. Listing in pages

Listing an address space's mappings, or a job's threads, may yield more than one message holds: 120 words and three capabilities. How are long lists returned, and how is listing bounded?

- **Options:** each call takes a cursor (an address for mappings, an opaque position for threads) and returns what fits in one message, with the next cursor; a capability is fetched for one listed entry per call, into the receiver's slots; results may change between calls unless the process or job is stopped. Or a long operation with preemption points that fills a memory object the caller supplies.
- **Blocks:** C15, C16.
- **From:** [Memory objects and mappings](#memory-objects-and-mappings); [Job capabilities](#job-capabilities); [0057](../decisions/0057-memory-objects-and-the-pager-protocol.md), rule 3; [0058](../decisions/0058-jobs-and-budgets.md), rule 9; the third review. **Backlog:** D155.

### K42. Capabilities yielded by listing

A memory-object capability got by listing mappings with the write right derives from the mapping's own copy of its memory-object capability ([0057](../decisions/0057-memory-objects-and-the-pager-protocol.md), rule 3), so revoking the object's capability, or the mapping's copy, reaches it, and Unmap, which revokes the mapping's copy before it deletes it, does too. It doesn't derive from the address-space capability used to list, so revoking a debugger's copy of that doesn't reach it ([0061](../decisions/0061-debugging.md), rule 4). Should it?

- **Options:** record each listed capability as a child of the address-space capability used to list, instead of the mapping's copy, which departs from seL4's tree, where children are copies of the same object or made from untyped memory, and changes [0057](../decisions/0057-memory-objects-and-the-pager-protocol.md), rule 3; or keep the gap, and let policy allow writing memory only where the lasting access is acceptable. 0061 rule 4 says a record closes the gap, so the first option needs one.
- C11 needed no answer. In C11's tree a copy of a mapping's copy is that copy's child, so revoking the mapping's copy, or anything it derives from, reaches it, as [0057](../decisions/0057-memory-objects-and-the-pager-protocol.md), rule 3 says. Deleting the mapping's copy alone doesn't: the copy stays under the object's capability. So C11's Unmap revokes each binding before it deletes it ([Derivation and revocation](#derivation-and-revocation)). Whether destroying an address space should also revoke its mappings' copies, rather than only delete them, is C15's to settle with the mapping records.
- **Blocks:** C15, C70.
- **From:** [Memory objects and mappings](#memory-objects-and-mappings); [0049](../decisions/0049-capability-spaces-rights-and-revocation.md), rules 2 and 4. **Backlog:** D152.

### K43. How a pager fills a frame

How does the pager fill the pending frame, without needing memory per page and without a writable mapping outlasting Supply?

- **Options:** a copy-in call, in which the kernel copies from a resident page of the pager's own into the pending frame; or the pager maps pending frames into a window it set up and paid for in advance, allowed even for a pending page of an immutable object, and Supply or Fail removes that mapping.
- **Blocks:** C15.
- **From:** [The pager protocol](#the-pager-protocol); [0057](../decisions/0057-memory-objects-and-the-pager-protocol.md), rule 6; the third review. **Backlog:** D158.

### K44. Priority of a page request

A page request is queued on the pager's endpoint at its carrier's priority. A higher-priority thread that joins the same page waits behind the pager's other requests. Should the request be requeued?

- **Options:** when a higher-priority thread joins a request the pager hasn't received, it becomes the carrier, and the request is requeued at its priority; or pagers serve requests in their own order, and the pager's priority band bounds the inversion ([0051](../decisions/0051-scheduling-timers-and-deadlines.md), rule 2).
- **Blocks:** C15.
- **From:** [The pager protocol](#the-pager-protocol); [0057](../decisions/0057-memory-objects-and-the-pager-protocol.md), rule 6; [0054](../decisions/0054-ipc-endpoints.md), rule 1; the third review. **Backlog:** D158.

### K45. Evicting or decommitting a pending page

What do Evict and decommit do to a pending page, and to the threads waiting on it?

- **Options:** free the frame, clear the mark, and resume the waiting threads to fault again, which sends a new request; or skip pending pages.
- **Blocks:** C15.
- **From:** [The pager protocol](#the-pager-protocol); [Decommit](#decommit); [0057](../decisions/0057-memory-objects-and-the-pager-protocol.md), rule 8; the third review. **Backlog:** D158.

### K46. A read-through clone whose original is destroyed

A clone of a pager-backed object may belong to any job. When the original is destroyed, by its pager or by the end of its job, what happens to the clone?

- **Options:** the clone is destroyed too, and its mappings removed; or the clone keeps the pages it has written, and an access to any other page gets a page-unavailable fault.
- **Blocks:** C15.
- **From:** [Copy-on-write clones](#copy-on-write-clones); [Ending a job](#ending-a-job); [0057](../decisions/0057-memory-objects-and-the-pager-protocol.md), rule 4; [0058](../decisions/0058-jobs-and-budgets.md), rule 10; the project owner's decision on POSIX private mappings. **Backlog:** D158.

### K47. The structure of shared pages

How are pages shared between snapshot clones represented, and how is the length of a chain of clones bounded?

- **Options:** a hidden node apart from both sides, as Fuchsia's snapshot clones keep; or chains of shadow objects, as Mach's.
- **Blocks:** C15.
- **From:** [Copy-on-write clones](#copy-on-write-clones); [0057](../decisions/0057-memory-objects-and-the-pager-protocol.md), rule 4. **Backlog:** D158.

### K48. Telling a pager which pages are least recently used

When the memory server can't lend to a job, pagers evict the job's least recently used clean pages ([0058](../decisions/0058-jobs-and-budgets.md), rule 6). How does a pager know which those are?

- **Options:** Query reports and clears the hardware access flag of each page; the kernel keeps an LRU order per object; or the pager approximates by the order of its own page requests.
- **Blocks:** C15, C16.
- **From:** [The pager protocol](#the-pager-protocol); the project owner's decision on readers and cache limits. **Backlog:** D158.

### K49. The syndrome in a fault message

Does a fault message carry the raw `ESR_EL1` and `FAR_EL1` values, or decoded fields?

- **Options:** the raw values, as seL4's VM faults do; decoded fields only; or both.
- C14's provisional fault message carries the raw `ESR_EL1` and the faulting address ([Fault delivery](#fault-delivery)); C15's `aspis.kernel.fault/1` settles it.
- **Blocks:** C15.
- **From:** [Fault delivery](#fault-delivery); [0056](../decisions/0056-faults-and-page-fetch-deadlines.md), rule 3. **Backlog:** D156.

### K50. A fault in flight when its endpoint is unset

If the capability that set a thread's fault endpoint is revoked while the thread's fault is queued or delivered, what happens to the thread?

- **Options:** the fault is withdrawn, the thread is suspended and the fault logged, as for a thread with no fault endpoint; or a delivered fault stands until it is replied to.
- C11 needed no answer: a binding's state is its slot, and its unbind step leaves room for either option ([Kernel bindings that hold capabilities](#kernel-bindings-that-hold-capabilities)).
- **Settled with C12:** a fault still queued when its endpoint's copy is deleted is withdrawn, and the thread is then one with no such endpoint: without a fault endpoint it is suspended and the fault logged; without a timeout endpoint, a timeout fault becomes a wait for the refill, and a context-withdrawn fault a silent strand. Only the fault queued on the endpoint whose copy is deleted is withdrawn: removing the timeout endpoint leaves a fault queued on the fault endpoint. A fault already delivered stands until its reply object is replied to or destroyed, or the thread's wait is canceled, as in seL4. A reply resumes the thread; a cancel or a destruction ends the fault with no result, and the thread goes on as its fault's kind allows ([Fault delivery](#fault-delivery)): one on the fault endpoint re-executes its instruction, and faults again if the cause remains. C12 built the queued half for its own faults, and C14 for faults queued on real endpoints: the unbind step takes the thread out of the endpoint's queue. C15's page-unavailable faults take the same path. See [Fault delivery](#fault-delivery).
- **Blocks:** C15.
- **From:** [Fault delivery](#fault-delivery); [0056](../decisions/0056-faults-and-page-fetch-deadlines.md), rule 1; the third review. **Backlog:** D151.

### K51. Memory waits on the fault path

The records decide that the mapping's fetch timeout bounds a fault's whole wait, the wait for memory included ([0056](../decisions/0056-faults-and-page-fetch-deadlines.md), rule 4), and that a canceled memory wait takes a memory fault at once ([0058](../decisions/0058-jobs-and-budgets.md), rule 6). Still open: how a memory request is withdrawn when its thread times out or is canceled; whether a memory request carried by one thread passes to another, as a page request does; and whether the fetch timeout is armed afresh when a thread repeats its access after Supply and then waits for memory for its own mapping.

- **Options:** withdraw the request if the memory server hasn't received it, else let it complete; or pass it on like a page request.
- C14 needed no answer: it sends no memory requests. Kernel-sent one-way messages reuse its endpoint queues.
- **Blocks:** C15, C16.
- **From:** [Waiting for a page](#waiting-for-a-page); [Memory requests and reclaim](#memory-requests-and-reclaim); the third review. **Backlog:** D154.

### K52. The fetch timeout's representation

What unit and range does a fetch timeout have, and is zero allowed?

- **Options:** a duration in the virtual count's units ([0051](../decisions/0051-scheduling-timers-and-deadlines.md), rule 5), with a maximum this note sets; zero meaning "fail at once unless resident".
- **Blocks:** C15.
- **From:** [Waiting for a page](#waiting-for-a-page); [0056](../decisions/0056-faults-and-page-fetch-deadlines.md), rule 4. **Backlog:** D154.

### K53. Rights on a job's capability

Which rights does each job operation need, and how is the memory server's capability limited to giving and taking back memory?

- **Options:** read to list, write to stop, resume and end, and a separate derived capability for memory; or a separate memory-account object per job, which the memory server holds instead of a job capability.
- **Blocks:** C16.
- **From:** [Job capabilities](#job-capabilities); [0058](../decisions/0058-jobs-and-budgets.md), rule 9; the third review, as resolved by the project owner's decision that processes don't hold their job's capability. **Backlog:** D152.

### K54. Reclaim at a limit

How does the memory server learn that a job, or which ancestor, is at its limit, and how does it find the pagers of the objects in that job? Its answers to a memory request (lend, free, refuse) are operations on the job's capability, not a reply; only a runtime's `aspis.memory/1` call gets a reply ([0058](../decisions/0058-jobs-and-budgets.md), rule 6).

- **Options:** the memory request names the job at its limit; pagers register the jobs they keep for their objects with the memory server; or a cache job's memory endpoint is its own pager's, which evicts directly.
- **Blocks:** C16.
- **From:** [Memory requests and reclaim](#memory-requests-and-reclaim); [0058](../decisions/0058-jobs-and-budgets.md), rule 6; the project owner's decision on readers and cache limits. **Backlog:** D158.

### K55. Reclaim under an ancestor's limit

When an ancestor's limit is reached, the memory server reclaims in that ancestor's subtree and lends within the limit. Which jobs' pages does it evict first?

- **Options:** the faulting job's own pages first, then its siblings' borrowed pages; or least recently used across the subtree.
- **Blocks:** C16.
- **From:** [Memory requests and reclaim](#memory-requests-and-reclaim); [0058](../decisions/0058-jobs-and-budgets.md), rule 6. **Backlog:** D158.

### K56. Targeting borrowed memory

Reclaim evicts pages held in borrowed memory, but user space can't tell which frames sit in borrowed pieces. How is that targeted?

- **Options:** Query also reports which resident pages sit in borrowed pieces; Evict takes a "borrowed only" flag; or the memory server asks a pager for a number of pages, and the kernel picks them from borrowed pieces.
- **Blocks:** C16.
- **From:** [Memory requests and reclaim](#memory-requests-and-reclaim); [0058](../decisions/0058-jobs-and-budgets.md), rule 7; the third review. **Backlog:** D158.

### K57. Dirty pages at a limit

When the memory server can't lend to a job, does it also have the job's pagers write back and evict dirty pages before it refuses?

- **Options:** clean pages only, so the fault never waits for a write-back; or dirty pages too, under the memory server's deadline.
- **Blocks:** C16.
- **From:** [Memory requests and reclaim](#memory-requests-and-reclaim); [0058](../decisions/0058-jobs-and-budgets.md), rule 6. **Backlog:** D158.

### K58. Whether the call check also checks the call's place

Besides checking that a system call comes from the library's code range, does the kernel check that each call comes from the place in the library that makes it, as Fuchsia's kernel does for its vDSO?

- **Options:** the range check only; or also a check of each call's place, from a table the build generates.
- **Blocks:** C17.
- **From:** [The kernel interface library](#the-kernel-interface-library); [0059](../decisions/0059-the-kernel-interface-library.md), rule 4. **Backlog:** D156.

### K59. The entry table's details

What are the width of each field, the table's own version, and how a runtime learns that an interface or version is missing? Do entries report the highest minor version of each major, so that a runtime can check the minimum minor it needs?

- **Options:** none named.
- **Blocks:** C17.
- **From:** [The kernel interface library](#the-kernel-interface-library); [0059](../decisions/0059-the-kernel-interface-library.md), rule 5. **Backlog:** D156.

### K60. Where the library is mapped

Does the address space's creator choose the library's address, or is it fixed in every address space?

- **Options:** the creator chooses any page-aligned address; or a fixed address. Whether its placement is randomized is C78's (D145).
- **Blocks:** C17, C78.
- **From:** [The kernel interface library](#the-kernel-interface-library); [0059](../decisions/0059-the-kernel-interface-library.md), rule 3. **Backlog:** D156.

### K61. Support period of the library's major versions

How long is each major version of the kernel's interfaces supported? This is a decision, not mechanism.

- **Options:** set with the API policy ([0014](../decisions/0014-versioned-object-apis.md), rule 7).
- **Blocks:** C17's release policy, not the prototype.
- **From:** [0059](../decisions/0059-the-kernel-interface-library.md), rule 6. **Backlog:** D115, which already asks it, the kernel interface library included. No new entry.

### K62. How a spawner knows the job

How does the spawner check that the untyped memory given to spawn belongs to a job it manages, and how does a caller get a job to spawn a child into?

- **Options:** a kernel operation on a job's capability that says whether an untyped capability is that job's; the caller names the job by a handle the process manager issued, beside the untyped memory; or the process manager makes a child job on request and returns its untyped memory.
- **Blocks:** C16, C17.
- **From:** [Native spawn and program loading](#native-spawn-and-program-loading); [0060](../decisions/0060-processes-native-spawn-and-elf.md), rule 2. **Backlog:** D159.

### K63. Rights of the main-thread capability

With the write right, spawn's caller could suspend the child and write its registers without a Cedar decision ([0061](../decisions/0061-debugging.md), rule 4). Which rights does the capability spawn returns carry?

- **Options:** no write right; no thread capability, and instead an eventcount advanced when the process ends; or the write right, accepting that a parent may debug its children.
- **Blocks:** C17, C70.
- **From:** [Native spawn and program loading](#native-spawn-and-program-loading); [0060](../decisions/0060-processes-native-spawn-and-elf.md), rule 2. **Backlog:** D152.

### K64. What a runtime needs to make its own threads

Which capabilities does a process get beyond those named in spawn: untyped memory of its job and how much, its own capability space and address space, and a scheduling context or a way to get one? Who provides the main thread's scheduling context?

- **Options:** spawn gives the process its address space and capability space with the write right, a share of the untyped memory given to spawn, and a scheduling context configured within the job's share; or the process asks the process manager for each thread. Depends on [K14](#k14-who-configures-scheduling-contexts).
- **Blocks:** C17.
- **From:** [Native spawn and program loading](#native-spawn-and-program-loading); [0060](../decisions/0060-processes-native-spawn-and-elf.md), rules 4 and 7. **Backlog:** D159.

### K65. The startup block's layout

What are the startup block's field order and widths, its byte order, its version scheme, and where it is mapped? What are the main stack's size and guard, and the thread-pointer area's layout for `PT_TLS` (AArch64 uses TLS variant 1)?

- **Options:** little-endian like the boot information, since it is an in-memory structure ([0041](../decisions/0041-boot-abi.md), rule 2); tagged records like the boot information; or a fixed header.
- **Blocks:** C17.
- **From:** [The startup block](#the-startup-block); [0060](../decisions/0060-processes-native-spawn-and-elf.md), rule 4. **Backlog:** D159.

### K66. The tail of a writable segment

When a writable segment's file data ends partway through a page, the rest of that page must read as zero, but the clone shows the executable's bytes there. How is it zeroed? What segment alignment does the spawner require, given 4 KiB pages ([0048](../decisions/0048-kernel-memory-and-address-spaces.md), rule 3) and the initial image's 64 KiB alignment ([0037](../decisions/0037-initial-image-format-and-contents.md), rule 1)?

- **Options:** the spawner writes zeros into the clone's page, which gives it a frame of its own; or the build pads writable segments so their file data ends on a page boundary.
- **Blocks:** C17.
- **From:** [Native spawn and program loading](#native-spawn-and-program-loading); [0060](../decisions/0060-processes-native-spawn-and-elf.md), rule 3. **Backlog:** D159.

### K67. A process named after it starts

A process spawned before it can be named has no ID in its startup block ([0050](../decisions/0050-ids-for-kernel-objects.md), rule 6). How does it learn its ID once it has one?

- **Options:** it asks the process manager; or the manager writes it into a page the process can read, and advances an eventcount.
- **Blocks:** C17.
- **From:** [Kernel objects and IDs](#kernel-objects-and-ids); [0060](../decisions/0060-processes-native-spawn-and-elf.md), rule 4. **Backlog:** D159.

### K68. The symbol table's format and the build ID's hash

Which hash names the build? Are names stored mangled or demangled, and with what length limit? Are local symbols included? What are the stub section's name and the boot-information record's type number?

- **Options:** SHA-512, as the initial image's digest uses ([0041](../decisions/0041-boot-abi.md), rule 3); SHA-256; or BLAKE3. Mangled or demangled names.
- **Blocks:** C70.
- **From:** [The panic symbol table](#the-panic-symbol-table); [0061](../decisions/0061-debugging.md), rule 2. **Backlog:** D160.

### K69. A debugger read of a page that isn't resident

The kernel fails such a read with "not resident", and the caller is meant to touch the page and retry ([0048](../decisions/0048-kernel-memory-and-address-spaces.md), rule 5). A debugger can't touch a page in the target's address space.

- **Options:** the manager maps the object itself, using the memory-object capability that listing with write yields, and touches the page; a kernel operation that sends the page request for an address in another address space, and lets the caller wait with a deadline; or debuggers and crash dumps show such pages as absent.
- **Blocks:** C70.
- **From:** [Debugger access to threads and memory](#debugger-access-to-threads-and-memory); [0061](../decisions/0061-debugging.md), rule 3. **Backlog:** D160.

### K70. Hardware debug state

How many hardware breakpoints and watchpoints does a thread get, when the processor's count in `ID_AA64DFR0_EL1` varies? Are debug registers switched eagerly or lazily? How does a single step that enters the kernel resume correctly?

- **Options:** none named yet.
- **Settled in part with C12:** the minimum. No thread has hardware debug state. Each core writes 0 to `MDSCR_EL1` (no `KDE`, `MDE` or `SS`) and, where there is a PMU, to `PMUSERENR_EL0`. A `BRK` from EL0 is a debug fault, and any other debug exception from EL0 a user-exception fault ([Fault delivery](#fault-delivery)). Breakpoint and watchpoint counts, eager or lazy switching, and single steps stay with C70.
- **Blocks:** C70.
- **From:** [Debugger access to threads and memory](#debugger-access-to-threads-and-memory); [0061](../decisions/0061-debugging.md), rule 3. **Backlog:** D160.

### K71. The private clone's extent

Does the breakpoint clone cover the whole code mapping, or only the pages that hold breakpoints? How is a code mapping made of 2 MiB blocks split?

- **Options:** the whole mapping; or only the pages touched.
- **Blocks:** C70.
- **From:** [Software breakpoints in a private clone](#software-breakpoints-in-a-private-clone); [0061](../decisions/0061-debugging.md), rule 4. **Backlog:** D160.

### K72. Crash dump contents

Which notes does a dump carry (`NT_PRSTATUS`, `NT_FPREGSET`, `NT_ARM_TLS` and others)? Are pages that aren't resident fetched or left out? How large may a dump be?

- **Options:** none named yet beyond those notes.
- **Blocks:** C70, in M4.
- **From:** [User crash dumps](#user-crash-dumps); [0061](../decisions/0061-debugging.md), rule 5. **Backlog:** D160.

### K73. Dynamic linking

Does ASPIS have shared libraries? If so, where does the dynamic linker live, and how does an executable name it? This is a decision, not mechanism.

- **Options:** a user-space linker in the process, named by the executable's `PT_INTERP` header, as on Linux and Fuchsia.
- **Blocks:** C47 (M6), not the prototype.
- **From:** [Native spawn and program loading](#native-spawn-and-program-loading); [0060](../decisions/0060-processes-native-spawn-and-elf.md), rule 6. **Backlog:** D162.

### K74. Keeping a Fail's error key

Fail gives an error key of 36 octets for a range, and every thread waiting on a page in it gets a page-unavailable fault with that key. Where does the kernel keep the key until each of those faults is delivered? And by which call does a handler fetch the full error from the pager?

- **Options:** in the pending-page record, charged to the object's job, as the [call-language specification](call-language.md#l43-keeping-a-fails-error-key) suggests. The full error comes by an ordinary call on the pager, which C15 and C17 define.
- **Blocks:** C15, C17.
- **From:** [The pager protocol](#the-pager-protocol); [0057](../decisions/0057-memory-objects-and-the-pager-protocol.md), rule 7; [0065](../decisions/0065-typed-errors-and-minor-versions-on-the-wire.md), rule 1. **Backlog:** D158.

### K75. The identify operation

Is identify, which reads a capability's kind and rights, a published method of the capability-space interface, `aspis.kernel.cspace`, or internal to `aspis-rt`?

- **Options:** a published method of `aspis.kernel.cspace`, which the [call-language specification](call-language.md#l41-the-identify-operation) assumes meanwhile; or an operation internal to `aspis-rt`, which the network server and generated stubs both use.
- C11 needed no answer: the kernel operation exists either way ([Capability spaces and lookup](#capability-spaces-and-lookup)).
- **Blocks:** C17.
- **From:** [Capability spaces and lookup](#capability-spaces-and-lookup); [0047](../decisions/0047-the-kernel-follows-sel4.md), rule 3; [0066](../decisions/0066-capability-parameters-and-server-streams.md), rules 1 and 4. **Backlog:** D152.

### K76. Older majors of the interfaces the kernel calls

How is a fault handler, pager or memory server served when it speaks an older major of `aspis.kernel.fault`, `aspis.kernel.pager` or `aspis.kernel.memory_request`? No bind fixes the version of a message the kernel sends.

- **Options:** major 1 only, read tolerantly, as the [call-language specification](call-language.md#l21-older-majors-of-the-interfaces-the-kernel-calls) assumes meanwhile, until a second major exists.
- **Blocks:** C15, C17.
- **From:** [Endpoint operations and messages](#endpoint-operations-and-messages); [0064](../decisions/0064-the-call-header-and-wire-encoding.md), rule 9. **Backlog:** D156.

### K77. When the kernel unmasks SError

When does the kernel unmask SError (`PSTATE.A`), and what does its SError handler do? C13a leaves it masked at EL1, as the firmware hands it over, so an asynchronous external abort waits until it is unmasked.

- **Options:** unmask it on each core once that core's vectors and stack are set up, and on every return to EL0, as Linux does, with a handler that reports and panics; or leave it masked in the kernel and unmasked only at EL0.
- **Settled with C12:** each core unmasks SError once its vectors, its stack and its per-core data are set, and EL0 runs with it unmasked. An SError taken at EL1 or from EL0 is reported, its ESR and ELR on the UART, and the kernel panics. Two windows keep it masked: the entry from EL0, until `sp` is the core's entry stack, and the way back, from where `sp` points at the thread's saved registers until `ERET`, so an SError is never taken onto a thread object (`kernel/src/exceptions.rs`). The entry from EL0 also resets `FPCR` to 0 once it has saved the thread's, so the kernel's code never runs with a thread's FP trap enables or rounding mode, and the way back puts `DSB NSH; ISB` after its `ERET`, against straight-line speculation, as Linux does. The Spectre-BHB mitigation for the EL0 vectors (a branch-history loop, or `SMCCC_ARCH_WORKAROUND_3`) is left to MH's hardening. The boot core does this from C12; the other cores as C12 brings them up.
- **Still open:** an SError from EL0 panics the node, and ASPIS's drivers do MMIO from user space (C20). An uncontained but recoverable syndrome from EL0 (`ESR_EL1.AET` UEO or UER) might instead become a user-exception fault on the running thread. C20 and C78 (RAS) revisit it.
- **Blocks:** C20, C78.
- **From:** [The kernel's interrupt controller](#the-kernels-interrupt-controller) (C13a). **Backlog:** D153.
