<!-- SPDX-FileCopyrightText: 2026 Nicole Roy -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# TLA+ specs

*2026-11-26, updated 2026-12-22. The TLA+ specs of the kernel's concurrent protocols ([0068](../docs/decisions/0068-the-fuzzing-and-differential-testing-gate.md), rule 10), checked with TLC v1.7.4 as the [call-language specification](../docs/design/call-language.md#model-checking) says. Their properties are the [kernel specification](../docs/design/kernel-specification.md#model-checking)'s.*

Each spec comes with the chunk whose protocol it models. C12's is scheduling-context donation, which C14 extends with queued sends and faults. C14's are IPC endpoints and eventcounts. C15's are the pager protocol, with read-through clones, and snapshot clones' shares, whose trace validation C16 adds. C16's are jobs: their accounts, with pieces that follow seL4 and revokes from above, and the long operations that stop, resume and end them; and memory requests, which a fault sends to its paying job's memory server. C18's are the call protocol's reply cache, the first of a protocol above the kernel, and a passive server with its guardian, over the donation spec.

## Running them

Per change, the models and trace validations run in three shards (C16), each within a budget of 10 minutes from its start. `cargo xtask tlc --shard i/3` runs per-change shard i, as each of the three jobs of `ci.yml`'s `tlc` matrix does, on a runner of its own. `cargo xtask tlc` runs the three in turn, so it still checks every per-change model. The nightly run is in three shards too, and `cargo xtask tlc --nightly --shard i/3` runs nightly shard i within a budget of 60 minutes from its start. xtask enforces each budget by stopping the run and failing it. `nightly.yml` runs the three nightly shards as parallel jobs, each on its own runner; they never run in a build workflow.

- **The per-change shards.** `xtask/src/tlc.rs`'s `CI_MODELS` and `TRACED` tables name each per-change model's and trace validation's shard. Shard 1 runs the three costliest donation models and C16's `JobRevoke.cfg`; shard 2 the other donation models, the endpoint models, and C16's `JobStop.cfg`, `JobLife.cfg` and three memory-request models; shard 3 the eventcount, pager and share models, C16's `Job.cfg` and `JobTraceReject.cfg`, and C18's three reply-cache models, then every trace validation. C16 split the job, on the project owner's decision of 2026-11-29, before its own specs landed: main's last run of it on CI (run 46354705047) took 442 s of its 10 minutes.
- **The nightly shards.** Nightly shard i runs per-change shard i first, its trace validations with traces of 200 steps, then the nightly models that `NIGHTLY_MODELS` assigns it. xtask's own tests, which `cargo xtask test --host` runs, check that each per-change model and trace validation is in exactly one per-change shard, that each nightly model is in exactly one nightly shard, and that every `.cfg` here is run somewhere.
- **The order.** Within a nightly shard the nightly models run cheapest first, so a run past its budget is killed in its costliest. `Job.nightly`, not yet measured, runs last in nightly shard 2, so a blow-up can't starve the models before it. `ReplyCache.nightly` runs last in nightly shard 3 for the same reason.
- **Without `--shard`.** `cargo xtask tlc` runs the three per-change shards in turn, within up to 30 minutes. `--nightly` runs the three nightly shards in turn, each within its own 60 minutes; on CI's runners that would take about 100 minutes, and it is for running everything by hand.
- **`--list`** prints what a run would check, in order, and exits.

| Per-change shard | What it runs | On the M-series machine below, 4 workers | On CI |
|---|---|---|---|
| 1 | `SchedDonation.cfg`, `SchedDonationRefine.cfg` and `SchedDonationSuspend.cfg`, then C16's `JobRevoke.cfg` and C18's `PassiveGuardian.cfg` and `PassiveGuardianLife.cfg` | 72 s before C18's, 23 s of it `JobRevoke.cfg`; C18's add about 12 s. It took 125 s on 2026-12-22 on a busy machine | 212 s in run 46354705047, before C16's; planned at about 325 s, and about 55 s more for C18's |
| 2 | `SchedDonationTwo.cfg`, `SchedDonationDestroy.cfg`, `SchedDonationQueue.cfg`, `IpcEndpoint.cfg`, `IpcEndpointDestroy.cfg` and `IpcEndpointLife.cfg`, then C16's `JobStop.cfg`, `JobLife.cfg`, `MemoryRequest.cfg`, `MemoryRequestEnd.cfg` and `MemoryRequestLife.cfg` | 75 s, 33 s of it C16's | 135 s in run 46354705047, before C16's; planned at about 340 s |
| 3 | The four eventcount models, `Pager.cfg`, `PagerDestroy.cfg`, `PagerLife.cfg`, `PagerShare.cfg`, C16's `Job.cfg` and `JobTraceReject.cfg`, C18's `ReplyCache.cfg`, `ReplyCacheOneWay.cfg` and `ReplyCacheLife.cfg`, then the eight trace validations of 100 traces of 80 steps | 58 s before C18's, 25 s of it C16's `Job.cfg`, `JobTrace.cfg` and `MemoryRequestTrace.cfg`; C18's add about 16 s. On 2026-12-20 the shard took 74 s before C18's constants grew, which adds about 6 s, and 131 s at the end, with other work on the machine, when every model took longer. C19a's gives to the store make `Job.cfg` take 1.7 times as long, so the shard is estimated at about 88 s on a quiet machine; it took 135 s on 2026-12-21 on a busy one | 92 s in run 46354705047, before `PagerShareTrace.cfg`, C16's and C18's; planned at about 335 s |

| Nightly shard | What it runs | On the M-series machine below, 4 workers | On CI, planned at 4.5 times |
|---|---|---|---|
| 1 | Per-change shard 1, then `EventcountSets.nightly`, `SchedDonationRefine.nightly`, `EventcountBound.nightly`, `PagerLife.nightly`, `IpcEndpoint.nightly` and C16's `MemoryRequest.nightly` | 72 s, then 374 s: 26 s, 40 s, 74 s, 111 s and 123 s, then `MemoryRequest.nightly`, unmeasured | about 34 minutes and `MemoryRequest.nightly`'s, unmeasured |
| 2 | Per-change shard 2, then `PagerShare.nightly`, `PagerDestroy.nightly` and `Pager.nightly` (C15), then `SchedDonation.nightly`, then C16's `Job.nightly`, last since it is not yet measured | 75 s, then 371 s and `Job.nightly`: under 1 s, 6 s, 55 s, 309 s, before K78's cut, which isn't measured yet (below), then `Job.nightly`, unmeasured | about 34 minutes and `Job.nightly`'s, unmeasured |
| 3 | Per-change shard 3, its traces 200 steps long, then `SchedDonationQueue.nightly` and `SchedDonationLive.nightly`, then C18's `ReplyCache.nightly`, last since it is not yet measured | 74 s, then 402 s, 154 s and 248 s, then `ReplyCache.nightly`, unmeasured | about 36 minutes and `ReplyCache.nightly`'s, unmeasured |

Measured on 2026-11-28, C15's nightly models on 2026-11-29, and the per-change shards on 2026-12-01, with C16's job and memory-request models and raw revokes, each shard's total within 88 s, on an Apple M-series machine, under `nice`, with 4 workers and `-deadlock`, as xtask runs TLC. CI's 4-vCPU arm64 runners give TLC 2 workers. In the nightly run of 2026-11-28 they took 2.3 to 4.3 times as long as that machine for each per-change model, `SchedDonationSuspend.cfg` the most (145 s against 34 s). Each shard is planned at 4.5 times the machine's time, or at CI's own where that is longer, with at least a third of each budget left free: within 400 s per change, and 40 minutes nightly. `PagerLife.nightly` moved from nightly shard 2 to shard 1 with the split, so shard 2, which now starts with per-change shard 2, stays near 34 minutes before `Job.nightly`. The nightly traces take about as long as the per-change ones: starting the tests and TLC costs more than the extra steps. `crates/ksched`'s, `crates/kipc`'s, `crates/kvm`'s, `crates/kjob`'s, `crates/kinterface`'s, `crates/klog`'s, `crates/spawn`'s, `crates/ksyms`'s, `crates/core-dump`'s, `crates/call`'s, `crates/session`'s and `crates/boot`'s seeded host tests at 20 times their per-change runs, and `crates/keys`' lives of the key service at 3 times, run before nightly shard 1's TLC, outside its budget, in about a minute on CI for the first two; `crates/kvm`'s time alone is unmeasured there, `crates/kjob`'s took about 1 s on the M-series machine, `crates/call`'s 8 s, `crates/session`'s about 15 s, `crates/boot`'s about 20 s with C72's shutdowns, and `crates/keys`' 50 s. `crates/memory-server`'s and `crates/pager`'s (C83) and `crates/entropy`'s (C21), at 20 times too, run before nightly shard 2's TLC, outside its budget: about 100 s on that machine, and unmeasured on CI. So do `crates/tree`'s, `crates/time`'s and `crates/net`'s, and `crates/keys`' root-key sessions (C35), at 20 times: about 30, 18 and 15 s, and 3 to 5 s, on that machine, and unmeasured on CI. `crates/ip-server`'s (C75) and `crates/nts`'s (C34c) run there too, at 20 times: about 43 and 11 s on that machine, and unmeasured on CI. In shard 1, `crates/crash-copy`'s lives of a disk's places (C85) come last, at 3 times, which is 3,000 lives: 5,000 took 191 s on that machine, and unmeasured on CI. `crates/devices`'s, `crates/pci`'s, `crates/virtio`'s, `crates/driver`'s, `crates/manager`'s, `crates/names`'s and `crates/display`'s at 20 times, and `crates/store`'s at 5 times, run before nightly shard 3's TLC, outside its budget too: about 2 minutes and 50 to 75 s on that machine, and unmeasured on CI. In shard 3 too: `crates/rpc`'s `peers_random` (C29) at 20 times, about 90 s on that machine, and `crates/authz`'s and `crates/tree-replica`'s lives (C30a) at 10 times, about 80 s there; both unmeasured on CI.

- xtask fetches `tla2tools.jar` into `build/tla/` and checks its pinned SHA-256 first.
- It copies the specs into `build/tla/run/` and runs TLC there, so TLC's state files never land in `specs/`.
- TLC gets at most min(4, cores / 2) workers, at low priority (`nice -n 10`).
- It needs a JRE, 11 or later. CI uses the runner's Java 21, with no setup action: the Temurin 21 the image preinstalls, else Ubuntu's `openjdk-21-jre-headless`. xtask gives Java half the machine's memory (`-XX:MaxRAMPercentage=50`) rather than its default quarter: the nightly's `JobTraces` module, 100 traces of 200 steps, needs more than 3 GiB, and ran out of memory on CI's 16 GiB runners in every nightly run from 2026-12-03 to 2026-12-11 (eight runs; 2026-12-07's didn't start). On a machine with more than 16 GiB it gives 8 GiB (`-Xmx8192m`): with half of a 128 GiB Mac's memory as the limit, two runs grew to 24 GiB.

CI's `tlc` job, in its three shards, runs when a change touches `specs/`, `crates/ksched/`, `crates/kipc/`, `crates/kvm/`, `crates/kjob/`, `crates/kcap/`, `crates/kmem/`, `crates/call/`, `xtask/`, `.github/workflows/`, `.github/actions/`, `rust-toolchain.toml`, `Cargo.toml` or `Cargo.lock`: the specs, the code whose traces it validates, or what defines the job.

## Scheduling-context donation (C12)

The protocol is in the kernel specification's [Passive servers and taking a context back](../docs/design/kernel-specification.md#passive-servers-and-taking-a-context-back). `crates/ksched`'s `donation` module is its one implementation, which the kernel runs over its objects.

| File | What it is |
|---|---|
| `SchedDonationCore.tla` | The state, one record `s`, and every action but the take-back's walk |
| `SchedDonationAtOnce.tla` | Take-back as one atomic step, walk included. Safety only |
| `SchedDonation.tla` | Take-back in bounded batches: the cut at once, then one walk step at a time, interleaved with everything else. The invariants, the properties, and the refinement `AO!Spec` |
| `SchedDonationTrace.tla` | Trace validation: the Rust's states must start at `Init` and move only by `Next` |
| `SchedDonation*.cfg` | The models below |

The objects are numbers: threads `1..NT`, reply objects `1..NR`, contexts `1..NS`, and `Nil` is 0. Context i starts bound to thread i. The other threads start as passive servers, each receiving on its own reply object.

### C14's extension: queued sends and faults

C14 extends the spec, behind the constant `WithQueue`, with what donation sees of an endpoint's queue. The queue itself, its order and its badges are C14's own spec's.

- **A queued send or call** (`SendWait`, state `"send"`) is delivered to any receiver as a call (`DeliverCall`), which donates as a call does, or as a send (`DeliverSend`), which ends both waits and leaves the receiver's reply object idle.
- **A queued fault** on the fault endpoint (`FaultWait`, fault kind `"endpoint"`) is delivered as a donating call; a timeout or context-withdrawn fault is delivered as a plain call. A delivered fault is a call whose caller has `flt` set. However it ends, by a reply, a cancel, a cut or a destruction, it ends with no result, and its reply object is left invalid if it didn't end by a reply. So the thread goes on as its fault's kind allows, which the spec doesn't model: it re-executes a faulting instruction, or goes on where its budget ran out once it has a refill, or stays without a context. A late reply from the handler fails with "no caller" (K50). With `WithQueue`, `FaultReplied` is off: a fault is delivered, then replied to.
- **The kernel's wakes** (`Wake`) end a send, a receive, a queued fault or a kept wait with "replied", "destroyed" or no result: a message or count came, the object was destroyed, or the sender restarts.
- **"Destroyed"** (K30): destroying a call's reply object, or the server its call donated to, ends the call "destroyed", not "canceled", in every model; so does destroying a receiver's reply object.

The C12 models set `WithQueue = FALSE` and explore the states they did, but for the destruction models, where "destroyed" now tells apart states that "canceled" merged.

### C18's extension: a queued call that loses its context

A call still queued when its thread loses its home context ends "canceled", undelivered, since it has nothing left to donate; a queued plain send stays. Both are the state `"send"` here. So `UnbindSC` and `DestroySC` take one of `UnbindOutcomes`, or of `DestroySCOutcomes`, which allow both for a home thread in that state: its wait ends "canceled", or it stays. `UnbindEffect` is the unbinding alone. The at-once spec allows both too, so the refinement holds. This adds steps and no states: a ready thread without a context was reachable before. That the Rust ends calls and only calls is `crates/ksched`'s host tests' to check, and `crates/kipc`'s. In `IpcEndpoint.tla`, which has no contexts, the canceled call is a `Cancel` step.

The refinement with the queue is checked only by `SchedDonationRefine.nightly.cfg`, which, like `SchedDonationQueue.nightly.cfg`, hasn't run since this change (2026-12-22). In their place two small models of that refinement ran once, in a scratch copy, and passed: 2 threads, 2 replies and 1 context (17,116 states), and 2 threads, 1 reply and 2 contexts (16,708 states).

### What each property checks

| Kernel specification bullet | Operator in `SchedDonation.tla` |
|---|---|
| Each context is bound to at most one thread, and a thread runs only on a context bound to it | `OneContextPerThread`, `HolderIsWhereTheContextIs`; every action that runs a thread requires `Runs` |
| Along a chain, the reply objects lead from the caller to the thread that holds the context; no context is lost or duplicated | `ChainWellFormed`, `RepliesAccountedFor`, `ServingWellFormed` |
| A canceled or timed-out caller gets its context back at once; a server's later reply fails with "no caller" and never reaches the caller | `ContextBackAtOnce`, `ReplyReachesOnlyItsCaller` |
| Each passive server left without a context gets one context-withdrawn fault, if it has a timeout endpoint | `StrandedGetWithdrawn` (at least one, written apart from the step that sends it), `WithdrawnOnlyByItsStep` (at most one), `OwedAreStranded` |
| A long chain followed in bounded batches ends in the same state as one followed at once | `Refinement` (`AO!Spec`, under `RunAll`), and `WalksEnd` |
| Suspend keeps the wait (ADR 0061, rule 3) | `SuspendOnlyFlags` |
| C14: a delivered fault ends with no result, however it ends, and is a call while it lasts | `FaultResumesSilently`, `WaitsWellFormed`; `ContextBackAtOnce` takes "destroyed" and a fault's empty result |

Two readings that the spec makes precise:

- **The walk decides when it reaches a server.** Whether a stranded server gets its fault depends on whether it has a timeout endpoint, and is still without a context, at that step.
- **The refinement holds where nothing interferes.** "Ends in the same state" is checked in the `Refine` model, where Cancel, Deadline and the destroys aren't enabled on a pending walk's objects. Those actions would be decided differently had the walk already passed. That model leaves SetTep and suspend out entirely: with SetTep it took over 6 minutes. The full interleaving is checked with the invariants, in the other models.

### The models and their times

Measured on 2026-11-27 on an Apple M-series machine, under `nice`, with 2 workers, as CI's runners give `cargo xtask tlc`.

| Model | Constants | What it adds | Distinct states | Time |
|---|---|---|---|---|
| `SchedDonation.cfg` | 3 threads, 2 replies, 1 context | Full interleaving: invariants, action properties, `WalksEnd` | 17,704 | 2 s |
| `SchedDonationTwo.cfg` | 3, 2, 2 contexts, two timeout endpoints | Non-donating calls, their replies and cancels, and two contexts at once | 152,300 | 16 s |
| `SchedDonationRefine.cfg` | 3, 2, 1, destruction | The refinement | 68,103 | 31 s |
| `SchedDonationDestroy.cfg` | 3, 2, 1, destruction | Destruction in full interleaving, with `WalksEnd` | 134,676 | 11 s on 4 workers, with `WalksEnd` (6 s before it, on 2) |
| `SchedDonationSuspend.cfg` | 3, 2, 1 | Suspend, and setting and removing timeout endpoints | 1,880,416 | 69 s |
| `SchedDonationQueue.cfg` | 3, 2, 1, `WithQueue` | C14's queued sends and faults, their delivery and wakes: invariants, action properties, `FaultResumesSilently`, `WalksEnd` | 167,236 | 17 s |
| `SchedDonationTrace.cfg` | 4, 3, 2, every action, `WithQueue` | 100 traces of 80 steps from the Rust | 8,100 | 3 s |
| `SchedDonation.nightly.cfg` | 4, 3, 1, two timeout endpoints, destruction | Chains of three: invariants and action properties, nightly only (shard 2) | 10,352,018 | 309 s on 4 workers |
| `SchedDonationLive.nightly.cfg` | 4, 3, 1, two timeout endpoints | Chains of three: invariants, action properties and `WalksEnd`, nightly only (shard 3) | 1,846,334 | 248 s on 4 workers |
| `SchedDonationQueue.nightly.cfg` | 3, 2, 1, destruction, `SetTep`, `WithQueue` | Queued sends and faults with destruction and timeout endpoints set and removed: invariants and action properties, nightly only (shard 3) | 4,531,512 | 154 s on 4 workers |
| `SchedDonationRefine.nightly.cfg` | 3, 2, 1, `WithQueue` | The refinement with queued sends and faults, nightly only (shard 1) | 162,316 | 71 s; 40 s on 4 workers |

The donation models take about two and a half minutes on 2 workers, and a minute and a half on 4. With C14's models below, the whole per-change run takes about three and a quarter minutes on 2 workers, and 127 seconds on 4 (on 2026-11-28). Chains of two cover a cut in the middle of a chain, and two take-backs on one context while a walk is pending. If a model outgrows the budget, shrink its constants first, then move an action into a model of its own, as Suspend and SetTep are, and as `WithQueue` is: with it, the refinement model took 71 seconds without destruction, so it runs nightly.

Chains of three run nightly, in two models that each fit a shard. `SchedDonationLive.nightly.cfg` checks liveness without destruction, and `SchedDonation.nightly.cfg` destruction without liveness. Until 2026-11-28 one model had every action but `WithQueue`, with liveness. It passed 40.9 million distinct states, still growing, in 75 minutes on 4 workers on the M-series machine. On CI it was killed after 54 minutes, when the nightly's single 60-minute budget ran out, so no other nightly model ran. Suspend and `SetTep` now stay at chains of two. `SchedDonationQueue.nightly.cfg` leaves `WalksEnd` out: with it, the model took 466 s on 4 workers, not 154. Neither the queue nor `SetTep` changes a walk, so `WalksEnd` is checked with destruction in `SchedDonationDestroy.cfg`, with the queue in `SchedDonationQueue.cfg`, and at chains of three in `SchedDonationLive.nightly.cfg`. One case is left: destruction can splice a stale reply out of the middle of a walk, which needs a walk of three replies, so only chains of three reach it. `SchedDonation.nightly.cfg` checks that splice against the invariants but not `WalksEnd`. It needs no liveness model of its own: the splice leaves a shorter walk, `RepliesAccountedFor` checks that each reply on it is still stale and on exactly one walk, and weak fairness on `StepAt` steps that walk to its end.

- **Suspend stays at chains of two.** Suspend only multiplies the states. `susp` is read only by `Runs`, which it can only disable, by the guards of `Suspend` and `Resume`, and by `SuspendOnlyFlags`. It is written only by `Suspend`, `Resume` and `DestroyThreadEffect`. So a model's states with suspend are its states without it, each with any subset of its live threads suspended. That was checked: `SchedDonation.cfg` with `WithSuspend` has exactly 8 x 17,704 = 141,632 distinct states. Transitions and liveness carry over too. A `Suspend` or `Resume` step changes only `susp`, and the action properties don't read it, so they hold on those steps. The fairness, weak fairness on `StepAt`, doesn't depend on `Runs`, so `WalksEnd` is unaffected. `SuspendOnlyFlags` is checked per change, in `SchedDonationSuspend.cfg`.
- **Open: setting and removing timeout endpoints at chains of three isn't checked.** A model of chains of three with `SetTep`, safety only, took 34,727,124 distinct states and 902 s on 4 workers on the M-series machine, about 68 minutes on CI, past a shard's budget. So it was left out on 2026-11-28. `SetTep` interleaved with everything else is checked at chains of two, per change in `SchedDonationSuspend.cfg`, and nightly with destruction and the queue in `SchedDonationQueue.nightly.cfg`. A `VIEW` that hides `res`, which only the history reads, might cut the model by two to three times; that isn't tried yet.

## A passive server and its guardian (C18)

A passive server's worker runs on its callers' scheduling contexts, and a guardian, on a context of its own, lends it a spare one when a caller leaves. The endpoint is calls-only: the kernel specification's [Passive servers and taking a context back](../docs/design/kernel-specification.md#passive-servers-and-taking-a-context-back) gives what that means. All of it is built: the kernel's part, and the two programs in `crates/session` (`Passive` and `Guardian`, C21). Nothing validates traces of the programs against this spec: their host tests, and steps R41 to R47 and R49 of the test root program, check the same properties on the code.

| File | What it is |
|---|---|
| `PassiveGuardian.tla` | The donation protocol's state and effects, with the take-back in batches, and the programs' own state, one record `g`: the queue of callers, and what the worker and the guardian do next |
| `PassiveGuardian.cfg`, `PassiveGuardianLife.cfg` | The models below |

Threads `1..NT-2` are the callers, `NT-1` the guardian and `NT` the worker, which starts on the last context, the spare. A caller may call, leave, lose its context, get it back, or run out of budget, at any step. The start is modeled too: the worker may run out of the spare any number of times before its first receive.

**Left out:** the callers have one priority, so the queue is first come, first served; with several, a caller may wait as long as others above it keep calling. The end of a caller's thread is its cancel, as far as the server sees. Past the guardian's deadline for the start, the process ends, which isn't modeled. And nothing cancels the worker or ends the endpoint: while the worker waits it has no context, the end of its wait brings it none, and the guardian hears nothing, so it is ready for good without one, until its process is ended through its job.

### What each property checks

| Property | Operator |
|---|---|
| The worker is never ready without a context, except until the walk has sent its context-withdrawn fault; while a fault of its is delivered, the guardian has it | `WorkerNeverStuck` |
| Whatever waits in the queue is a call that will lend a context, every call served has lent one, and a worker that waits has none | `CallsAlwaysDonate` |
| The spare is bound only to the worker, and only before its first receive or while it finishes a request whose caller left | `SpareOnlyWithoutCaller` |
| A caller has its own context, unless its delivered call has lent it | `CallerHasItsContext` |
| The worker forgets an answer only if its caller's call ended with it, and keeps one only if it had no caller | `AnswersJudgedRight` |
| The donation protocol's own | `Invariants`, `ContextBackAtOnce`, `FaultResumesSilently` |
| The worker reaches its first receive | `WorkerStarts` |
| It comes back to its receive from every request | `WorkerReturns` |
| The spare is given up in the end, always | `SpareComesBack` |
| A queued caller is served or leaves, and a served call ends | `CallsEnd` |

The liveness properties assume that the walk and the guardian go on, and that a worker that is let run time after time takes its next step, since each budget gives it some progress.

**What the model found.** The worker must know whether its answer arrived. As first planned, it judged that by the guardian's count of rescues, read when a request arrived. But a caller can leave between the delivery and the worker's first instruction, and then its rescue is already in the count, and a lost answer looks as if it had arrived. The count is no longer used: `reply_recv` on a calls-only endpoint says "no caller" and receives nothing (C21; [0054](../docs/decisions/0054-ipc-endpoints.md), rule 2). The count also kept answers that had arrived, when the next caller left at once.

**A budget that is spent as its call arrives** is the step `PBudget` right after a delivery. The spec always had it. The kernel didn't, until C21: it left the worker waiting for the caller's refill, with no fault sent. The spec has no time, so it can't tell a fault at once from one after a refill; the kernel's test `ipc_a_call_with_a_spent_budget_brings_the_timeout` and step R49 check that.

### The models and their times

Measured on 2026-12-22 on an Apple M-series machine that was busy, with 3 workers.

| Model | Constants | What it adds | Distinct states | Time |
|---|---|---|---|---|
| `PassiveGuardian.cfg` | 4 threads, two of them callers, 2 replies, 4 contexts | Safety | 3,176 | 1 s |
| `PassiveGuardianLife.cfg` | The same | Liveness, with two callers that can keep the queue full | 3,176 | 5 s |

## IPC endpoints (C14)

The protocol is in the kernel specification's [Endpoint operations and messages](../docs/design/kernel-specification.md#endpoint-operations-and-messages) and [IPC deadlines and cancellation](../docs/design/kernel-specification.md#ipc-deadlines-and-cancellation). `crates/kipc`'s `endpoint` module is its one implementation, which the kernel runs over its objects. It runs donation through `ksched::donation`, so this spec leaves contexts out: every thread runs on its own, and no call donates. `SchedDonation.tla`'s queue extension checks what donation sees of the queue.

| File | What it is |
|---|---|
| `IpcEndpoint.tla` | One endpoint: send, send without blocking, call, faults sent as calls, receive, reply, and reply and receive; cancels and deadlines; priority changes while queued; releasing a badge and canceling its sends; destroying the endpoint and reply objects. The invariants and the properties |
| `IpcEndpointTrace.tla` | Trace validation, as `SchedDonationTrace.tla`'s |
| `IpcEndpoint*.cfg` | The models below |

The state is one record `s`. Threads `1..NT` each send with a capability whose badge is `1 + (t - 1) % NB`. The queue `q` is the sequence of its threads in the order they are served. A thread joins it after every queued thread whose priority is at least its own: the Rust's tree order by priority, then arrival, without arrival numbers, so the state stays finite. `dbit` is the delivered bit a wait's end writes (K30), and `rw` whether a send was restarted at its `SVC` when its badge was released.

### What each property checks

| Kernel specification bullet, and the plan's additions | Operator in `IpcEndpoint.tla` |
|---|---|
| A call ends exactly once: with its reply, "canceled", "timed out", "object destroyed" or an error. A reply object answers at most one call | `CallEndsOnce` (a delivered call's end), `QueuedEndsOnce` (a queued call or send ends undelivered, or restarts at its `SVC`; a queued send ends "replied" only in a step a receive could have made, on the live endpoint with another running thread's result "replied", since the state doesn't record which action ran), `OneCallEndsPerStep` (no step, a reply's included, ends two delivered calls), `ReplyAnswersOne` (each pending reply object names its one caller, which waits on it) |
| Waiting senders and receivers are served in priority order, first come first served within a priority | `PriorityOrder` (every delivery takes the queue's head), `QueueWellFormed` (the queue is ordered by priority). First come first served within a priority is `Insert`'s definition, a thread joining after its equals, which no invariant checks, since the state keeps no arrival order: trace validation (`IpcEndpointTrace.cfg`) checks the Rust's order against it |
| A call's result says whether it was delivered; one ended before delivery was never seen | `CallEndsOnce` (the bit is set exactly for a delivered call that ended without its reply), `NeverSeenIfEndedFirst` |
| A fault ends with no result, and is never restarted at its `SVC` | `FaultSilent` |
| A released badge's sends: none joins again, and every queued one is canceled in the end | `NoJoinUnderRevoked`, `BadgeCancelEnds` |
| A destroyed endpoint releases every queued thread, one per step, and is gone in the end | `DrainedWhenGone`, `DrainEnds` |

### The models and their times

Measured as the donation models are.

| Model | Constants | What it adds | Distinct states | Time |
|---|---|---|---|---|
| `IpcEndpoint.cfg` | 3 threads, 2 reply objects, priorities 1 and 2, 1 badge | Every operation, with priorities that change while queued: invariants and action properties | 318,768 | 12 s |
| `IpcEndpointDestroy.cfg` | 3, 1, one priority, 2 badges, badges and destruction | Badges released and their sends canceled; the endpoint and its reply objects destroyed | 355,039 | 8 s |
| `IpcEndpointLife.cfg` | 2, 1, one priority, 2 badges, badges and destruction | Liveness: `DrainEnds`, `BadgeCancelEnds` | 9,817 | 1 s |
| `IpcEndpointTrace.cfg` | 4, 3, priorities 1 and 2, 2 badges, every action | 100 traces of 80 steps from the Rust | 8,100 | 2 s |
| `IpcEndpoint.nightly.cfg` | 3, 2, priorities 1 and 2, 2 badges, every action | Everything at once, nightly only (shard 1) | 7,781,240 | 123 s on 4 workers |

The nightly model was timed again on 2026-11-28 ([Running them](#running-them)), with `OneCallEndsPerStep` and `QueuedEndsOnce`, which add no states.

## Eventcounts (C14)

The protocol is in the kernel specification's [Eventcount operations](../docs/design/kernel-specification.md#eventcount-operations), [Wait sets](../docs/design/kernel-specification.md#wait-sets) and [Threads bound to an eventcount](../docs/design/kernel-specification.md#threads-bound-to-an-eventcount). `crates/kipc`'s `eventcount` module is its one implementation.

| File | What it is |
|---|---|
| `Eventcount.tla` | Eventcounts with waits, advances from system calls and interrupts, and the work list's units; wait sets, with entries added and removed during waits; bound eventcounts, with receivers that lose and regain their contexts; cancels, deadlines and destruction. The invariants and the properties |
| `EventcountTrace.tla` | Trace validation, as `SchedDonationTrace.tla`'s |
| `Eventcount*.cfg` | The models below |

Waiters are nodes: thread t's is node t, and entry i of wait set w is node `NT + (w - 1) * NI + i`. A node is linked into an eventcount's waiters with a target, and the tree's order is by target, then node. `Max` stands for 2^64 - 1. A system call's advance is one step: the kernel holds its lock throughout, so nothing interleaves with it. How many reached waiters it wakes before its preemption point finds an interrupt pending is chosen, and the rest are left pending, as the Rust does (K31). `pending` is the mark that puts an eventcount on a work list, exactly once. `rp` flips at each report of a bound eventcount's advance to a thread, so a report is a visible step even when it would leave the rest of the state as it was; the trace's projection flips it at each advance the Rust reports. `PassiveRecv` is a receive made without a context, as a passive server's reply and receive makes it after its reply gives the donated context back. The trace's counts start `Max` below 2^64 - 1. Its waits and entries take targets from the count to two past it, so waiters gather just ahead of the count and an advance reaches several at once, and every fourth trace favors advances, so it reaches the Rust's real maximum. The `eventcount_traces` test counts the states with a pending eventcount and two or more reached waiters, the advances that reach two or more, and the traces that reach the maximum, and fails if a change to the harness loses them.

### What each property checks

| Kernel specification bullet, and the plan's additions | Operator in `Eventcount.tla` |
|---|---|
| An eventcount's count never decreases | `CountNeverDecreases` |
| An advance wakes every waiter whose target is at or below the count, and no other | `WakesOnlyReached` (no other), `NoLostWakeup` and `ReachedWoken` (every one: a reached waiter has a wake pending until it is woken) |
| A wait whose target is already reached returns at once, so no wake-up is lost between reading the count and waiting | `WaitReachedReturnsAtOnce`, `NoLostWakeup` |
| A system-call advance that reaches a preemption point adds one exactly once and is never restarted; its remaining wakes go to the work list (K31) | Not by TLC: the spec takes a system call's advance as one step by construction, so two advances would be two valid steps. `CountNeverDecreases` checks only that a step adds at most one. The guarantee is checked by `crates/kipc`'s host test `advance_preempted_queues_rest_once` and the in-QEMU test `ec_many_waiters_preempted` (count 1, no restart) |
| A wake batched for an interrupt reaches every waiter whose target the advance reached before the eventcount's pending mark clears | `NoLostWakeup`, `ReachedWoken`; `BatchUnit` clears the mark only with no reached waiter left |
| Revoking an eventcount capability, or deleting a wait-set entry's copy, removes that entry; a removal during a wait leaves the wait on the others, and the last one ends it with an empty mask (K08) | `EntriesWellFormed`, `WakesOnlyReached` (an empty mask only when an entry was removed in that step), `WsRemove` |
| One wait per wait set | `WsWait`'s guard, `s.waiter[w] = Nil`, checked by `WaitsWellFormed` (a thread is in `"wswait"` exactly when some set's waiter is it, so a second wait that took a set over would leave the first thread unaccounted for). `EntriesWellFormed` adds that a thread waits on at most one set, which only the trace model, with two sets, exercises |
| A bound eventcount's advance is reported once, never spuriously, and a receiver without a context is never woken by one | `NoSpuriousReport` (each report tells a count past last-seen, so none is repeated or made up, and last-seen moves only at a report, to the count it reports), `LastSeenBelowCount`, `PassiveNotWoken` (nothing is reported to a receiver without a context, and a receive made without one neither reports nor links), `WaitsWellFormed` (a receiver with a context is linked with target last-seen + 1) |
| A destroyed eventcount leaves its work list and keeps no waiter | `GoneClean` |

### The models and their times

| Model | Constants | What it adds | Distinct states | Time |
|---|---|---|---|---|
| `Eventcount.cfg` | 3 threads, 1 eventcount, maximum 2, destruction | Direct waits, both advances, the work list, cancels, deadlines and destruction, with liveness | 14,052 | 4 s |
| `EventcountSets.cfg` | 2, 2, one wait set of 2 entries, maximum 1, destruction | Wait sets: invariants and action properties | 119,614 | 6 s |
| `EventcountSetsLife.cfg` | 2, 1, one wait set of 2 entries, maximum 1, destruction | Liveness over wait sets: `ReachedWoken` with entry nodes | 4,715 | 2 s |
| `EventcountBound.cfg` | 2, 1, maximum 2, destruction | Bound eventcounts and passive receivers, with liveness | 95,223 | 8 s |
| `EventcountTrace.cfg` | 4, 2, two wait sets of 2 entries, maximum 12, every action | 100 traces of 80 steps from the Rust | 8,100 | 5 s |
| `EventcountSets.nightly.cfg` | 2, 2, one wait set of 2 entries, maximum 2, destruction | Wait sets up to a larger maximum, nightly only (shard 1) | 1,217,445 | 55 s; 26 s on 4 workers |
| `EventcountBound.nightly.cfg` | 2, 2 eventcounts, maximum 2, destruction | Bound eventcounts over two eventcounts, nightly only (shard 1) | 6,283,760 | 74 s on 4 workers |

Wait sets and bound eventcounts are checked in separate models: together, even at a maximum of 1, the state space passed 2 million states in two minutes. Liveness over the wait-set model's two eventcounts took three minutes, so `EventcountSetsLife.cfg` checks it over one eventcount. Trace validation checks steps and invariants only, never liveness. These nightly models check no liveness. They were timed on 2026-11-28 ([Running them](#running-them)).

## The pager protocol (C15)

The protocol is in the kernel specification's [The pager protocol](../docs/design/kernel-specification.md#the-pager-protocol) and [Waiting for a page](../docs/design/kernel-specification.md#waiting-for-a-page). `crates/kvm`'s `pager` and `range` modules are its one implementation, which the kernel runs over its objects.

| File | What it is |
|---|---|
| `Pager.tla` | One pager-backed object R and its job's frames; threads that each map all of R, or a read-through clone C of it, of a second job; page requests carried by faulting threads and joined by others; fetch timeouts as each fault attempt's countdown, with the batch's due set; cancels; Supply, Fail and Read-ahead; the work list's units; Evict as a long operation that faults help first; C's copy-on-write and decommit; unsetting the pager endpoint and canceling its sends; cutting C's read-through, by revoking its copy of R's capability, in steps, with R living on; R's mappings going and R destroyed once C is cut, with C keeping the pages it wrote. The invariants and the properties |
| `PagerShare.tla` | An anonymous original A and its snapshot clone S, of a descendant job: Clone as a long operation on A, write-protect then copy; share records charged to the frame's maker; copy-on-write both ways and the last sharer's take-back; decommit; A's destruction killing S. The invariants and the properties |
| `PagerTrace.tla` | Trace validation, as `IpcEndpointTrace.tla`'s |
| `PagerShareTrace.tla` | Trace validation of `PagerShare.tla` (C16), as `SchedDonationTrace.tla`'s, with one addition: a unit of the Rust's copy may be a run of the spec's copy steps (below) |
| `Pager*.cfg` | The models below |

The kernel specification's [Copy-on-write clones](../docs/design/kernel-specification.md#copy-on-write-clones) has the clones' mechanism; `crates/kvm`'s `clone`, `share` and `destroy` modules are its implementation.

The objects are numbers: threads `1..NT`, pages `1..NP`, and `Nil` is 0. Frames are a count, since they are interchangeable: a page holds one exactly when its entry is pending or resident. `armed[t]` is thread t's fault attempt: 0 for none, else 1 plus the ticks left, so 1 is a deadline that has passed, and the state stays finite. A tick counts every attempt down and puts the waiters it brought to their deadline in `due`; the next tick waits until `due` is empty, as a core's batch ends every wait it found due. A waiter of an undecided request has `dec = "none"`; Supply and Fail decide every such waiter's end at once, `"resume"` or `"failed"`, and `WorkUnit` ends each one's wait in its own step. A fault on a page while Evict runs takes one of Evict's steps instead, unless its attempt's deadline has passed. Evict frees clean pages only, and the model keeps no dirty bit, so its second phase may end with any resident page left. A cancel ends the thread's fault attempt, as the kernel's does.

`act` names the step that made each state: `<<"touch", t>>`, `<<"cancel", t>>`, `<<"decommit", p>>` or `<<"other", 0>>`. The action properties read it, so a step that changes `s` as another action would is still told apart: a touch past its deadline that helped instead of faulting, or a step that took a page C wrote other than C's decommit. `View == s` is the `VIEW` of the models that check safety (`Pager.cfg`, `PagerDestroy.cfg`, `Pager.nightly.cfg` and `PagerDestroy.nightly.cfg`), so `act` adds no states there; the liveness models, `PagerLife.cfg` and `PagerLife.nightly.cfg`, have no `VIEW`, so `act` counts in their states. Trace validation records each Rust step's `act` beside its state (`Acts` in `PagerTraces`), so it holds the Rust's steps to the same actions.

The threads in `CT` map C instead of R. `cidx` is C's own entry of each page and `cfree` its job's free frames. A page C hasn't written reads R's: a fault there joins or sends R's request, charged to R's job, and a write copies R's resident page into a frame of C's job. The copy-on-write break clears C's other entries for the page in the same step: the Rust takes one step when C has one mapping and a long operation otherwise, so trace validation maps C in one thread only, and the host tests check the long operation. Evict clears only the entries of C's that map R's frames, and frees a page of R only once none does. Cutting C (K78) marks R destroyed for C, then clears C's entries of R's frames one a step, then takes C off R's readers; R is destroyed only after that, and frees a page only once no entry maps it. From the mark, an access by C to a page it hasn't written is a page-unavailable fault, and it helps no operation of R's. The cut is in the models where `WithCut` is `TRUE`; where it is `FALSE` and C exists, R is never destroyed, since C's copy keeps it alive.

Snapshot clones never meet a pager, so `PagerShare.tla` checks them apart, which keeps both state spaces small. Each page's shared frame, if any, is one share record's, so its count is the number of sides whose entry is `"shared"`. An entry is `"none"`, or maps the object's own page (`"own-ro"`, `"own-rw"`) or the shared frame (`"sh-ro"`). The host tests of `crates/kvm` (`clone`, `decommit`, `destroy`) check the Rust against the same invariants, through `kvm::check`, after every step of seeded runs under preemption. C15 left `PagerShare.tla`'s trace validation to C16, departing from its own plan, which had the pager traces reach a shared frame freed at count 0, and C16 added it on the project owner's decision of 2026-11-29 ([Trace validation](#trace-validation)). Its two jobs are `crates/kjob`'s: every page comes from kjob's store, the frames charged are kjob's counts, and kjob's invariants are checked after every step ([Trace validation](#trace-validation)).

### What each property checks

| Kernel specification bullet | Operator, in `Pager.tla` unless marked |
|---|---|
| A pending page has one request at most, and one carrier until it is received; a read-ahead page has none | `OneRequest` |
| Every page wait ends, and no waiter waits past its timeout | `WaitsEnd` (liveness, `PagerLife.cfg`); `NoWaitPastTimeout` and `DueExpires`: a waiter at its deadline is due, and every due thread has its `Expire` step, which these invariants check with deadlock checking off |
| Helping long operations can't keep a fault from timing out | `HelpBounded`: an access past its first attempt's deadline never waits, and one made while an operation runs takes a page-deadline fault instead of helping |
| A thread resumed from a page wait repeats the same access | `ResumeRepeats`: the same page, with the same attempt, unless the page is resident, which ends the attempt, or the wait was canceled, which ends it too. In the models the page can't change, since only `Touch` sets it; trace validation reads it from the Rust, the waiter's pending-page record or its attempt's address, so there it checks the Rust |
| A failed page's waiters get the key, whatever comes first; a supplied page's resume | `FailedWaitersGetKey`, `SuppliedWaitersResume` |
| Supply maps nothing, and no entry maps a frame the pager is filling or one that was freed | `SupplyMapsNothing`, `NoWritableFill` |
| Every frame stays charged to its object's job until it is freed, once, and a memory fault takes nothing | `Conserved`, `MemFaultTakesNothing` |
| After Evict, a drop or destruction, no waiter or request refers to a page or frame that is gone | `NoDangling`, `OneRequest`, `NoWritableFill` |
| A clone's write copies only into the clone, from its own job, never the original's | `NoWriterSpendsAnotherJob` (both specs) |
| A read-through clone keeps the pages it wrote when its read-through is cut, maps none of the original's after, and sends no request from the mark on (K46, K78) | `WrittenPagesStay`: a page leaves C only by C's decommit, its frame back to C's job; `CutMapsNothing`; `NoRequestAfterCut`; `CutClean` (no entry of C's maps R once C has left R's readers); `RootOutlivesReader` (R is destroyed only once C is cut). `HelpBounded` leaves out C's accesses once C is cut, which fault page-unavailable instead of helping. The host tests `revoking_the_presented_capability_cuts_the_clone` and `destroying_a_pager_object_leaves_clones_their_written_pages` check the Rust too |
| A shared frame and its record stay charged to the job that made the page until no object shares it, and every frame is freed once | `Conserved` in `PagerShare.tla` |
| No entry maps a frame its object doesn't hold, and none maps a shared frame writable, even across a copy-on-write break in another mapping | `NoStaleEntry` (`PagerShare.tla`) |
| A snapshot is of the original's pages as they were: none is written while the copy runs | `ProtectedWhileCopying`, `SharesAreSnapshots` (`PagerShare.tla`) |
| A killed clone keeps no mapping | `KilledMapsNothing` (`PagerShare.tla`) |

### The models and their times

Measured as the donation models are, on 2026-11-28, and again on 2026-11-29 for `Pager.tla`'s `act` and C15's last fixes. K78's cut, the constant `WithCut`, was measured in the per-change models on 2026-11-29; the nightly models' times with it are estimates, since nightly models run only in the nightly workflow (below).

| Model | Constants | What it adds | Distinct states | Time |
|---|---|---|---|---|
| `Pager.cfg` | 2 threads, 2 pages, 2 frames, a timeout of 1 tick, Evict, the endpoint unset and its sends canceled; thread 2 maps C, with 1 frame; no cut | Every action but destruction and the cut: invariants and action properties | 123,364 | 2 s |
| `PagerDestroy.cfg` | 2, 2, 1 frame, 1 tick, destruction and the cut; thread 2 maps C, with 1 frame | C's read-through cut, then R's mappings going and R destroyed while threads wait, with memory faults, and C keeping what it wrote | 12,372 | 1 s |
| `PagerLife.cfg` | 2, 1, 1 frame, 1 tick, Evict, the endpoint unset; no clone | Liveness: `WaitsEnd`, with no `VIEW`, so each state is counted once for each `act` that reaches it | 4,954 | 1 s |
| `PagerShare.cfg` | A and S each mapped by 1 thread, 2 pages, 3 frames for A's job and 1 for S's, destruction | Snapshot sharing: invariants and action properties | 1,489 | 1 s |
| `PagerTrace.cfg` | 3, 3, 2 frames, 2 ticks, every action, the cut included; thread 3 maps C, with 1 frame | 100 traces of 80 steps from the Rust: the invariants, and `Pager.cfg`'s action properties, in a universe no model checks | 8,100 | 3 s, the test's build included |
| `PagerShareTrace.cfg` | A and S each mapped by 1 thread, 3 pages, 3 frames for A's job and 2 for S's, destruction (C16) | 100 traces of 80 steps from the Rust: `PagerShare.cfg`'s invariants and action properties, in a universe no model checks | 7,132 | 2 s, the test's build included |
| `Pager.nightly.cfg` | 3, 2, 2 frames, 1 tick, every action but destruction and the cut; thread 3 maps C, with 1 frame | Three threads, two of them on R's requests, nightly only (shard 2) | 3,476,268 | 55 s on 4 workers |
| `PagerDestroy.nightly.cfg` | 2, 2, 2 frames, 2 ticks, every action, the cut included; thread 2 maps C, with 1 frame | The cut and destruction with every other action and a timeout of two ticks, nightly only (shard 2) | 514,888 before the cut; about 1.15 million with it, estimated | 6 s on 4 workers before the cut; about 14 s with it, estimated |
| `PagerShare.nightly.cfg` | A mapped by 2 threads and S by 1, 2 pages, 4 and 2 frames | A copy-on-write break that meets another mapping of the writer's object, nightly only (shard 2) | 2,238 | under 1 s on 4 workers |
| `PagerLife.nightly.cfg` | 2, 2, 2 frames, 2 ticks, every action but the cut; thread 2 maps C, with 1 frame, so R is never destroyed | Liveness with every other action, nightly only (shard 1) | 1,592,314 before the cut, with R destroyed; fewer now, unmeasured; `act`, which liveness keeps out of no `VIEW`, counts in them | 111 s on 4 workers before the cut; less now, unmeasured |

The per-change `tlc` job was already past two thirds of its 10 minutes before C15: main's last run of it on CI, on 2026-11-28 (run 46190736826), took 408 s, against the 400 s that keeps a third of the budget free. C15 adds about 8 s to the per-change run on the M-series machine: `Pager.cfg` 2 s, `PagerDestroy.cfg`, `PagerLife.cfg` and `PagerShare.cfg` about 1 s each, and `PagerTrace.cfg` 3 s. On CI each small model costs about 3 s, for the Java virtual machine's start, and each trace validation 7 to 9 s, its test's build included; the first build of `crates/kvm`'s `pager_traces` test, and of `crates/kcap` with it, comes on top. So C15 adds about 30 to 50 s there, and takes the job to about 7.3 to 7.7 minutes; main's last run took 442 s. On the project owner's decision of 2026-11-29, C16 split it into three shards before its own specs landed ([Running them](#running-them)). C15's nightly models were measured to completion on the M-series machine on 2026-11-29, as the other nightly models were. `Pager.nightly` as first planned, three threads with a timeout of two ticks and destruction, had not finished after 8 minutes, so it was split into `Pager.nightly` and `PagerDestroy.nightly`.

K78's cut multiplies `PagerDestroy.cfg`'s states by 2.23 (5,540 to 12,372, both measured), and the per-change run by well under a second. `Pager.cfg` and `PagerLife.cfg` leave it out, and are unchanged. The nightly models aren't run outside the nightly workflow, so their times with the cut are estimates at that factor. `PagerLife.nightly` with the cut would take about 250 s, past the 150 s that kept its nightly shard, then shard 2, within two thirds of its budget, so it sets `WithCut = FALSE`: C's copy then keeps R alive, R is never destroyed in that model, and liveness across the cut and R's destruction rests on the host tests (`a_waiter_from_the_clone_across_the_cut`, `pager_random`). `PagerDestroy.nightly` sets it, at about 14 s.

## Jobs (C16)

The mechanism is in the kernel specification's [Job memory](../docs/design/kernel-specification.md#job-memory), [Job capabilities](../docs/design/kernel-specification.md#job-capabilities) and [Ending a job](../docs/design/kernel-specification.md#ending-a-job), from [0058](../docs/decisions/0058-jobs-and-budgets.md). `crates/kjob` is its one implementation, which the kernel runs over its objects.

| File | What it is |
|---|---|
| `Job.tla` | The root job R, which holds the pages given to its store, `gv` of them, G at the start, and U pages of root-job untyped memory at the start, `ru` of them unbound and not given; `GiveStore`, the give-to-store call (C19a), with `WithGive`, which moves an unbound page into the store for good. The reset of a used page before its give changes no count, so it isn't modeled: `crates/kcap`'s host tests check it, and `crates/kjob`'s a give stopped inside it. A give that finds the store's slots full isn't modeled either, and neither the models nor the traces reach one, which takes more than 128 originals: the original's first page becomes the next slot page, so the store gains one page less than `ru` loses, and `Conserved` and `UntypedConserved` would need a count of slot pages. `crates/kjob`'s `store::check` and host tests cover it. R has two children, J1 and K, and J2, J1's child. Each job's pages as counts: free, charged, in reserved pieces, counted net of its children's pieces made from them, and in borrowed pieces (one page each), and the lent pieces an object lies in. A root child's reserved piece and every lent piece are made from root-job untyped memory, and J2's reserved piece from one of J1's; each piece's unbind, `UnbindRes` or `UnbindBor`, returns it to its giver's job, and is the only way a piece leaves a job. Carving, lending and taking back, of pages and pieces; raw revokes of pieces from above, `RawRevoke`, live or dying, with `WithRevoke`; charges; retypes, by anyone holding a job's untyped memory, as K's retype actor holds J1's; limits set; threads made; a debugger's suspends; stop and resume as walks of a subtree's threads, one a step; ends, which mark the job dying, walk its subtree as a stop does, then end each job deepest first: its objects torn down and its threads killed, its pieces unbound one a step, and its counts moved in one step. An end that reaches a job before the job's own end begins may first finish a take-back of one of its empty borrowed pieces, `FinishTakeBack`: the Rust's end helps a take-back that was already removing its piece, since it refuses the job's own calls. The spec keeps no take-back in progress, so it lets the end take any empty borrowed piece there, as `ReturnPiece` does once the job's own end begins; its states are ones other steps reach, so the models' counts of distinct states didn't change. Threads aren't tied to pieces, so a raw revoke kills none. The invariants and the properties |
| `JobTrace.tla` | Trace validation, as `PagerTrace.tla`'s: the traces label each state a raw revoke's unbind made (`Raw`), so that step must be `RawRevoke` and every other step `KernelNext`'s, every action but `RawRevoke`. What a raw revoke deletes in a job whose own end has begun is a step of its own there, without the label, the end's `Teardown`. A kjob step that only a raw revoke may take, such as a take-back of a piece in use, can't pass as one. The action properties are checked on the kernel's steps alone, as `TraceReservationKept` and `TraceOnlyManagersTakeReservations` |
| `JobTraceSteps.tla` | The steps of `JobTrace.tla`'s trace validation, `TraceInit`, `TraceNext` and `KernelStep`, written once. `JobTrace.tla` instantiates it with the generated traces, and `JobTraceReject.tla` with its hand-made one, so the negative test checks the steps the trace validation uses. It has no model of its own |
| `JobTraceReject.tla` | A negative test of `JobTrace.tla`'s labels: a hand-made trace whose last step removes a borrowed piece and its object from a live job. Labeled a kernel step it must be refused, and labeled a raw revoke it must be accepted. It checks `JobTraceSteps.tla`'s `TraceNext`, the one `JobTrace.tla` uses, so a change there that excused the step as a kernel step would fail it |
| `Job*.cfg` | The models below |

The jobs are strings and the threads numbers, `1..NT`: 1 and 2 of J1, 3 of J2, 4 of K, numbered in the order a walk of J1's subtree visits them, by job in pre-order, then by join number. `todo[j]` is the set of threads a walk on j still visits. A thread made while a walk runs over its job joins that walk's `todo` or not, as the walk's cursor has passed its job or not. `own[c]` marks that c's own end has begun, whichever end reached it; `Release` then moves c's counts, and ends an operation of c's own that an ancestor's end overtook. TLC found a bug in the first version, which the Rust shared: a take-back of pages could take the borrowed count a lent piece held. So a take-back takes at most `borrowed - piece_borrowed` pages, and, by the same reasoning, a carve at most `reserved - piece_reserved`: invariant 7, `PiecesBacked`.

### What each property checks

| Kernel specification bullet | Operator, in `Job.tla` |
|---|---|
| Every page is held by one job: the holdings and the unbound root-job untyped memory sum to G + U | `Conserved` |
| Every page of root-job untyped memory is unbound, bound as one job's net reserved piece or borrowed piece, or in the store since a give | `UntypedConserved` |
| A job holds exactly its reservation and what it borrowed | `HoldingMatches` |
| The reservations sum to the pages given to the store and the root-job untyped memory bound as reserved pieces | `ReservationsWithinRAM` |
| What the store was given stays given (C19a) | `StoreOnlyGrows` (action property, in `Job.cfg` and `JobTrace.cfg`) |
| Reserved pieces lie within the reservation, lent pieces within the loan, and an object only in a lent piece | `PiecesBacked`, `PiecesInUse` |
| A subtree never passes its limit, and a child's limit never passes its parent's | `LimitsHold`, `ChildLimitWithinParent` |
| No kernel operation takes a reservation away while its job runs; only a revoke from above, by a holder trusted not to, lowers it | `ReservationKept` (action property: on every step but a `RawRevoke`, a subtree's reserved total never falls while its top job is live); `OnlyManagersTakeReservations` (action property: a live job's reservation falls only by a carve into its own child or a raw revoke of its own piece). On the Rust's traces, `JobTrace.tla`'s `TraceReservationKept` and `TraceOnlyManagersTakeReservations` hold every step not labeled a raw revoke to the same, with no raw-revoke excuse |
| Taking back never touches a reservation | `TakeBackSparesReservation` (action property, on each take-back step) |
| Once no walk is pending, each thread's job-stopped flag is the OR of the stopped marks of its job and every ancestor | `StopFlagsMatch` |
| A job's resume never resumes a thread a debugger suspended | `DebuggerSuspendKept` (action property: on every step, a thread's suspend changes only by the debugger's own toggle, which changes nothing else). In `JobTrace.cfg` the traces' `dbg` is the test's own, which `crates/kjob` never reads or writes, so for the Rust the property rests on the two flags being apart, and the in-QEMU test `job_stop_and_resume` checks that a job's resume leaves a suspended thread suspended |
| A dying job gets no new reservation, loan, object or thread | `DyingRefuses` (action property; but for the pieces its children return as they unbind, and their reservations as they end) |
| An ended job holds nothing, and its threads are gone | `EndReturnsAll` |
| Every end ends, and every walk ends | `EndEnds`, `WalksEnd` (liveness, `JobLife.cfg`) |

### The models and their times

Measured on 2026-12-01, on the M-series machine, as the others are. `Job.nightly.cfg` runs only in the nightly workflow, so its time is unmeasured; the first nightly after C16 merges measures it. It has one page of root-job untyped memory. It trades `Job.cfg`'s third thread, J2's, for more pages, to keep the model within a nightly shard: J1's end tearing down a live J2 thread is checked per change, by `Job.cfg`. Raw revokes are checked per change, by `JobRevoke.cfg`, and not nightly. `Job.cfg` keeps one store page and one untyped page: with two store pages it took 57 s, so carving and lending pages to J1 together, which needs two, is reached only in `JobTrace.cfg`. U is never 0 in a model with accounts: no piece could be carved or lent.

C19a added `WithGive` on 2026-12-21, TRUE only in `Job.cfg` and `JobTrace.cfg`. With gives in every model, `JobRevoke.cfg` took 82 s instead of 32 s, and `JobLife.cfg` 59 s instead of 43 s, on a busy machine. So no model checks a give together with raw revokes, the liveness properties or the nightly's larger accounts; the traces mix gives, at most 4 each, with raw revokes. On the same busy machine, back to back, `Job.cfg` took 29 s without gives and 50 s with them, so its time below is an estimate from that ratio. If CI finds per-change shard 3 too slow, C18's three reply-cache models can move to shard 1.

| Model | Constants | What it adds | Distinct states | Time |
|---|---|---|---|---|
| `Job.cfg` | 1 store page and 1 untyped page, limits of 2, threads 1 to 3; accounts, ends and gives to the store (C19a) | Every action but stop, resume, the debugger and raw revokes: invariants and action properties | 2,556,096; 1,530,300 before C19a | about 34 s, estimated; 20 s before C19a |
| `JobRevoke.cfg` | 1 store page and 2 untyped pages, limits of 2, threads 1 and 2; accounts, ends and raw revokes (C16) | Raw revokes of reserved and borrowed pieces, nested ones included, racing carves, lends, take-backs and ends: invariants and action properties | 1,354,482 | 23 s |
| `JobStop.cfg` | 1 store page and 1 untyped page, limit 1, threads 1 to 3; stops, resumes, ends and the debugger, no accounts | Overlapping walks and ends | 89,109 | 2 s |
| `JobLife.cfg` | 1 store page and 1 untyped page, limit 1, thread 1; every action but the debugger and raw revokes | Liveness: `EndEnds` and `WalksEnd`, under weak fairness of each job's operation | 190,133 | 28 s |
| `JobTrace.cfg` | 64 store pages and 16 untyped pages, limits of 8, threads 1 to 4; every action, gives and raw revokes included, the raw revokes labeled | 100 traces of 80 steps from the Rust, 98 seeded and two written step by step: the invariants and the action properties, on the kernel's steps, in a universe no model checks | 8,647; 8,689 before the second trace written step by step, and 8,618 before C19a's gives | 3 s, the test's build included |
| `JobTraceReject.cfg` | 4 store pages and 2 untyped pages, limits of 4 | The negative test: `Rejected` (invariant) and `RawAccepted` (liveness) | 7 | under 1 s |
| `Job.nightly.cfg` | 3 store pages and 1 untyped page, limits of 3, threads 1 and 2; accounts and ends | Larger accounts, nightly only (shard 2, last) | unmeasured | unmeasured |

## Memory requests (C16)

The mechanism is in the kernel specification's [Memory requests and reclaim](../docs/design/kernel-specification.md#memory-requests-and-reclaim), K51 and K54, from [0058](../docs/decisions/0058-jobs-and-budgets.md), rules 6 and 7. `crates/kvm`'s `memreq` module is its one implementation, which the kernel's fault path runs.

| File | What it is |
|---|---|
| `MemoryRequest.tla` | The one memory request of a paying job J, whose free pages are a count: threads that fault on J's object, one of another job; a request carried by the first fault and joined by later ones; the memory server's receipt and its answers, "lent", "freed" or "refused", to the request it holds, current or stale; pages given, by a lend or a page freed elsewhere; a fault that meets a decided request helping one of its waiters end; timeouts, abstract, and cancels, which pass a queued request on or withdraw it; J's memory endpoint unset and set again; its badge's sends canceled; a limit that comes to bind; and J's end, which refuses new requests and joins, ends the request, and ends its waiters one a step. The invariants and the properties |
| `MemoryRequestTrace.tla` | Trace validation, as `PagerTrace.tla`'s |
| `MemoryRequest*.cfg` | The models below |

The record keeps no sequence number: `srv`, the request the memory server holds, is "fresh" while it is the record's received request and "stale" once the record has moved past it, which is what the Rust's sequence number tells apart. Timeouts are abstract: any waiter may time out at any step, and weak fairness makes each one do so in the end, so liveness holds with a memory server that never answers. The fault path's own checks before a request, the deadline that has passed already, and the kernel's raising of the faults, are the host tests' (`crates/kvm/tests/memreq.rs`).

### What each property checks

| Kernel specification bullet | Operator, in `MemoryRequest.tla` |
|---|---|
| One request per paying job: a queued request has one carrier, waiting on it | `CarrierIsWaiter` |
| No thread waits on an idle record, and a decided one ends its waiters before it is idle | `IdleHasNoWaiters`, `DecidedHasWaiters` |
| No request is made, and none joined, once the job's end has begun | `NoRequestWhileDying` (action property) |
| An answer to a request the record has moved past is refused, and changes nothing | `StaleAnswerRefused` (action property), `FreshIsReceived` |
| Each memory wait ends once, as its request says: repeat, "refused" or "at limit", "timed out" or "canceled" | `WaitEndsAsDecided` (action property) |
| A refusal is "at limit" exactly when a limit bound when the server received the request | `RefusalNamesTheLimit` (action property), `LimitOnlyReceived`, `CauseOnlyRefused` |
| A request out has its job's memory endpoint, whose loss ends it | `OutstandingHasEndpoint` |
| An ended job's record has no carrier and no waiter | `RecordEmptyAtEnd` |
| A memory fault takes nothing | `MemFaultTakesNothing` (action property) |
| Every memory wait ends, with a memory server that never answers too; every end ends | `WaitsEnd`, `EndEnds` (liveness, `MemoryRequestLife.cfg`) |

### The models and their times

Measured on 2026-11-30, on the M-series machine, as the others are. `MemoryRequest.nightly.cfg` runs only in the nightly workflow, so its time is unmeasured.

| Model | Constants | What it adds | Distinct states | Time |
|---|---|---|---|---|
| `MemoryRequest.cfg` | 3 threads, the third another job's, a pool of 1 page; every action but the end | Invariants and action properties | 11,160 | 1 s |
| `MemoryRequestEnd.cfg` | 3, the third another job's, 1 page; the end, no limit | The end racing every other action | 5,902 | 1 s |
| `MemoryRequestLife.cfg` | 2, the second another job's, 1 page; every action | Liveness: `WaitsEnd`, `EndEnds` | 5,816 | 1 s |
| `MemoryRequestTrace.cfg` | 3, the third another job's, 2 pages; every action | 100 traces of 80 steps from the Rust: the invariants and the action properties | 8,100 | 2 s, the test's build included |
| `MemoryRequest.nightly.cfg` | 4, the fourth another job's, 2 pages; every action | Larger, nightly only (shard 1) | unmeasured | unmeasured |

## The reply cache (C18)

The protocol is in [0071](../docs/decisions/0071-the-call-runtime.md), rules 1 to 6, and the call-language specification's [The reply cache](../docs/design/call-language.md#the-reply-cache). `crates/call`'s `cache` module and its server's runtime are its one implementation.

| File | What it is |
|---|---|
| `ReplyCache.tla` | One badge, whose holder makes one call for each request ID, sends it, sends it again, gives up, and reads its answer; the kernel, or a network server, which carries one copy at a time, gives it back at its deadline or when the client cancels, and may lose a remote caller's answer; the server, which refuses a late request, runs a new one, replays a finished one, and refuses one that runs or whose octets differ; methods that end, fail or refuse; the kernel's word that a caller on this node has the answer, which frees the entry at once; entries that expire; a one-way request's mark; and another holder of the badge, who uses the same IDs for requests of its own. The invariants and the properties |
| `ReplyCacheTrace.tla` | Trace validation, as `SchedDonationTrace.tla`'s |
| `ReplyCache*.cfg` | The models below |

Its limits, which the models don't check:

- One copy of a request ID is under way at a time, since a client waits for one kernel call. Copies that a network delays past the end of their call are C29's, whose network server must prevent them.
- One badge. The bounds for each badge and grant, and which grant pays, are the host tests' (`crates/call/tests/cache.rs` and `sessions.rs`).
- A mark takes no cell, and how many marks a server keeps isn't modeled.
- A stop is one action, for a cancel, a timeout or a server that goes. What the client's runtime retries by itself is the host tests' and the `call-client` fuzz target's.

### What each property checks

| Rule of 0071 | Operator, in `ReplyCache.tla` |
|---|---|
| A server executes each request at most once (rule 2, and [0004](../docs/decisions/0004-network-transparency-and-failure.md), rule 3) | `AtMostOnce` |
| A retry gets the answer of the one run, never another (rules 2 and 5) | `ReplayEqualsFirst` |
| A call reported as refused or unreachable ran nothing, and none of its copies runs later (rules 3 and 5) | `RefusedMeansNothingRan` |
| Every cell is free, or holds a request that runs or an answer (rule 4) | `CellsAccounted` |
| A request that arrives at its deadline or later never runs (rule 6) | `LateNeverRuns` (action property) |
| A remote session's answer is never forgotten early (rule 4) | `NoEarlyReleaseRemote` (action property) |
| An answer is forgotten early only once its caller has it (rule 4) | `EarlyOnlyAfterReceipt` (action property) |
| Every kept answer and mark goes in the end, confirmed or not, and every method ends | `EntriesEnd`, `RunningEnds` (liveness, `ReplyCacheLife.cfg`) |

The spec's `ASSUME` is what `crates/call`'s `limits::check` asks of a server: a retry of a call without a deadline is taken back before the window ends, `KWindow + Late <= Window`, and a deadline that a network server rebuilds is at most the allowance later. Breaking a rule in the spec makes TLC find a counterexample: C18 checked 20 such changes, among them an early release for a remote caller, an eviction, no allowance, a kernel deadline as long as the window, a deadline rebuilt one past the allowance, and a running request treated as if the server had never seen it, which only `ReplyCacheLife.cfg` finds, with its second cell.

### The models and their times

Measured on 2026-12-20, on the M-series machine, as the others are. `ReplyCache.nightly.cfg` runs only in the nightly workflow, so its time is unmeasured; by its parts it should take about 70 s there.

| Model | Constants | What it adds | Distinct states | Time |
|---|---|---|---|---|
| `ReplyCache.cfg` | 2 IDs, each sent up to twice, over 1 cell; no deadline or one of 2; on this node and remote | Invariants and action properties, in full interleaving | 2,678,908 | 10 s |
| `ReplyCacheOneWay.cfg` | 1 one-way ID, sent up to three times; no deadline, or 2 or 4 | The mark | 10,032 | under 1 s |
| `ReplyCacheLife.cfg` | 1 ID, sent up to twice, over 2 cells; the other holder | Liveness: `EntriesEnd`, `RunningEnds` | 48,136 | 2 s |
| `ReplyCacheTrace.cfg` | 4 IDs, the fourth one-way, each sent up to three times, over 2 cells; the other holder | 100 traces of 80 steps from the Rust: the invariants | 6,558 | 1 s |
| `ReplyCache.nightly.cfg` | `ReplyCache.cfg`'s, with the other holder | Larger, nightly only (shard 3, last) | unmeasured | unmeasured |

## Trace validation

The `donation_traces` test of `crates/ksched` runs seeded operations through `ksched::donation`, projects each state onto the spec's record, and, with `KSCHED_TRACE_OUT` set, writes them as the module `SchedDonationTraces`. TLC then checks that each trace starts at `InitState` and that each step is one of `Next`'s, or changes nothing. `Next` comes first in `TraceNext`, and the trace's state is compared with the state it makes: in the other order TLC v1.7.4 compares the trace's tuples with functions the spec built with `EXCEPT`, and can find an equal pair unequal, which C14's eventcount traces met. Deadlock checking stays on, so a step the spec doesn't allow stops the run. TLC reports a model with no initial state as no error, so an `ASSUME` checks that there are traces and that each starts at `InitState`, and `cargo xtask tlc` checks that TLC started every trace. This follows Cirstea and others, "Validating Traces of Distributed Programs Against TLA+ Specifications" (arXiv 2404.16075).

C15's are checked the same way: the `pager_traces` test of `crates/kvm` runs the spec's actions on `kvm`'s code over its host model, whose kernel is the test's harness (each thread's state, the clock in ticks, the due set), and, with `KVM_TRACE_OUT` set, writes the module `PagerTraces`, which `PagerTrace.tla` checks; `KVM_TRACES` and `KVM_TRACE_STEPS` set their number and length. The test counts the traces that pass a carrier's request on, fail a page with two waiters, time a waiter out before a Fail's unit, evict a pending page, take a memory fault, cancel a badge's request, copy a clone's page on a write, decommit a clone's page, and fault on a page of a destroyed original, and, for K78's cut, cut C with an entry to clear, fault through C after the cut while R lives, decide a C waiter after the cut, and destroy R after a cut, and fails if a change to the harness loses one. `pager_traces` and `share_traces` both also run C70's debugger access (`kvm::debug`) as the step `DebugTouch`: a debugger's read, or a write to a page its object already owns, of 8 octets, inside one page or across two. Such an access that finishes, or a refusal, must leave the projected state as it was, which the test asserts, so the trace holds a step that changes nothing; one that helps a long operation records that operation's unit. A debugger's write that breaks copy-on-write or a share is never generated: it matches no action of `Pager.tla` or `PagerShare.tla`, and only `crates/kvm`'s `tests/debug.rs` covers it. The harness's cut is one unit of revoking the capability C was made from per step; R's destruction waits for it, as `DestroyStart` does.

C16 adds `PagerShare.tla`'s: the `share_traces` test of `crates/kvm` runs the spec's actions on `kvm`'s snapshot clones over its host model, and, with `KVM_SHARE_TRACE_OUT` set, writes the module `PagerShareTraces`, which `PagerShareTrace.tla` checks; `KVM_TRACES` and `KVM_TRACE_STEPS` set their number and length, as for `pager_traces`. Each side is mapped by one thread, so a write's copy-on-write break is one step in the Rust, as in the spec. Long operations run one unit a step: the Clone op's units, a `CloneStep` each or through a fault on A that helps it, and A's teardown, which kills S; a decommit and the deletion of A's mapping run whole, as the spec's single steps do. The spec's `free1` and `free2` are each job's frame limit in the host model less the frames charged to it, and the pools hold pages enough that kernel records never run out, so a memory fault comes only when the spec's pool is empty. The Rust's copy unit visits only the index entries present, so one unit may pass over absent pages and then copy the next present one; `PagerShareTrace.tla`'s `CopyUnit` takes such a unit as that run of the spec's copy steps, each of which only moves the cursor, and nothing else. Without it, TLC finds the first such unit a deadlock. The test counts the traces that write-protect an entry, help the Clone from a fault, pass over an absent page in a copy unit, break copy-on-write in A and in S, take the last share back, take a memory fault, decommit a shared page, destroy A while S is made, and, in the kill, clear an entry of S's, release a share and free a frame A shared, and fails if a change to the harness loses one.

C16's own are `JobTrace.tla`'s: the `job_traces` test of `crates/kjob` runs seeded calls into `kjob` over its host model, where kcap's slots and kjob's records share one map of words, and kcap's deletion, with hooks that tear down the test's threads and memory objects, revokes what an end revokes. With `KJOB_TRACE_OUT` set, it writes the module `JobTraces`; `KJOB_TRACES` and `KJOB_TRACE_STEPS` set their number and length. The pool's untyped memory is 16 one-page givers, the spec's U: a root child's reserved piece and every lent piece take a free one, and J2's reserved piece takes a process copy of one of J1's reserved pieces with nothing made from it. The projection's `ru` is U less the root job's bound counts. Each harness step is one call: a carve, a lend, a take-back, a charge or uncharge of a memory object's frame, a retype, a set limit, a thread made, a debugger's toggle, or one unit of a stop, resume or end. A take-back of a piece runs whole, from a job with no operation in progress, so it is one of the spec's steps; the host tests check its units. Or it stops once its walk is done and it is removing its piece, its units so far invisible to the spec, and is finished later: by its job's next take-back call, as `TakeBackPiece`, or, once an ancestor's end has begun and refuses the job's calls, by that end as it reaches the job, as `FinishTakeBack`. A raw revoke of a giver runs kcap's revoke one deletion unit at a time, and records a state after each unit that unbinds a piece, each the spec's `RawRevoke` and labeled so in the module's `Raw`; the units that delete objects fold into the next unbind's step. So the harness revokes only givers whose pieces hold no thread and no charged frame, and at most one object in a borrowed piece, but in a job whose own end has begun. There, each unit that frees frames, kills a thread or empties a borrowed piece does what the end would do next, so it is recorded as the end's `Teardown`, a kernel step, without the label. The harness makes one in 64 of the revokes that take over an end's work in this way, or that find the process's copy of every piece below the giver already deleted, so most ends still do their own teardown and return their own pieces. Every other revoke it draws it makes, those that find an ending job's pieces empty included. It reads what lies below a giver from the derivation tree, since an end deletes a piece's untyped copy before what was made from it, and it asserts that no unbind it labels moves a frame or kills a thread. Until 2026-12-22 it went by the copies, so it took such a piece for one already gone, and the nightly's 200-step traces met a revoke that freed a frame of J2's inside its `RawRevoke`. A revoke of J1's root giver above J2's nested piece records J2's unbind, then J1's. A job's threads are made in the order of their numbers, so their join numbers keep the spec's order. The test counts the traces that stop a job inside a stopped one, end J1 with J2 live, finish an end, kill a thread or free frames in a teardown, return a piece, refuse a retype while dying, take a piece back, make a thread stopped, carve into J2 from J1's piece, return J2's piece to J1's, raw-revoke a reserved piece, a borrowed piece and a borrowed piece with an object, unbind a nested piece before its parent's in one revoke, raw-revoke an ending job's empty piece, kill an ending job's thread and free an ending job's frames in a raw revoke, have a take-back overtaken by a raw revoke, and leave a take-back removing its piece, then finish it by its job's call and by an ancestor's end, and fails if a change to the harness loses one. The last two of the traces are written step by step, so the thinnest cases are always reached. In the first, J1 gets a reserved piece and J2 a reserved piece carved from it and a lent piece, whose take-back is left removing it; J1's end then finishes J2's take-back and returns J2's reserved piece to J1's. In the second, a raw revoke of J1's giver finishes what J2's end had begun in J2's piece, which holds a thread and two frames; then J1 ends with a thread in a lent piece. `share_traces` runs over `crates/kjob` too: its two jobs are kjob's, carved from the root job's reservation, so its pages come from kjob's store and its frames charged are kjob's counts, and kjob's invariants are checked after every step; kernel records take pages from the same free counts, so the frame limits, not the free counts, stand for `PagerShare.tla`'s pools.

C16's memory requests are checked the same way: the `memreq_traces` test of `crates/kvm` runs the spec's actions on `kvm::memreq` and the fault path over its host model, with kjob's jobs, and, with `KVM_MEMREQ_TRACE_OUT` set, writes the module `MemoryRequestTraces`, which `MemoryRequestTrace.tla` checks; `KVM_TRACES` and `KVM_TRACE_STEPS` set their number and length. The paying job is J1: an anonymous object of J1 whose first page every thread has touched, so its index node and the threads' tables are there, and each later fault needs one frame and nothing else. The spec's `free` is J1's free pages in kjob, and a give is a lend from kjob's pool, or a decommit of a resident page. The harness's end marks J1 dying, runs `memreq::finish_unit` one unit a step, then in one step unsets the memory endpoint, kills J1's threads and destroys the object. The test counts the traces that join a request, pass a carrier's request on, withdraw one, help a decided request, answer a stale request, receive and refuse at a limit, time a waiter out after a decision, unset the endpoint after receipt, cancel the badge's sends, lend, decommit, start an end with a request out, end a received request, refuse a dying job's fault, end the job, and fault on the destroyed object after, and fails if a change to the harness loses one. It also passes at 200 steps, as the nightly runs it.

C14's traces are checked the same way. The `endpoint_traces` and `eventcount_traces` tests of `crates/kipc` run seeded operations through `kipc`'s modules, over a store that also runs `ksched::donation`, and, with `KIPC_TRACE_OUT_EP` and `KIPC_TRACE_OUT_EC` set, write the modules `IpcEndpointTraces` and `EventcountTraces`, which `IpcEndpointTrace.tla` and `EventcountTrace.tla` check. Since C18, half the endpoint traces also unbind and bind contexts, and half of those, a quarter of all, mark the endpoint calls-only in their first steps. The spec has neither: a queued call that ends so is its `Cancel` step, and the others change nothing it sees. The test counts the marks, the receives on a marked endpoint that give up a context or get a call with its context, the refused sends, the queued calls that an unbind ends the servers that lose their caller's context, and the answers that have no caller, after which nothing is received, and fails if a change to the harness loses one. `KIPC_TRACES` and `KIPC_TRACE_STEPS` set their number and length. The state the capability layer keeps, such as whether an endpoint is draining or a badge was released, is recorded by the test as the kernel's capability operations would leave it.

C18's are checked the same way: the `cache_traces` test of `crates/call` runs seeded clients against the Rust and, with `CALL_TRACE_OUT` set, writes the module `ReplyCacheTraces`, which `ReplyCacheTrace.tla` checks; `CALL_TRACES` and `CALL_TRACE_STEPS` set their number and length. Every other trace runs a server's whole runtime, `aspis_call::server::Core`, on a session of this node. That runtime runs a request while it takes the message, so the test fills in the states between, and reads the last one from the cache again: a step the runtime took wrongly leaves a state that no step of the spec reaches. The others run the cache alone, in the runtime's order of asking it, with requests that run at once and mostly remote sessions, which a runtime with several threads and C29's network server would reach. The client's sends ask `ids::kernel_deadline` for their deadlines, as the client's runtime does. The test counts the traces that run a request, replay an answer, release one early, let one expire, see a mark again, refuse, meet the other holder, fill the cache, and end a method nobody waits for, and fails if a change to the harness loses one.
