<!-- SPDX-FileCopyrightText: 2026 Nicole Roy -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# 0071. The call runtime: request IDs, the reply cache and deadlines

- **Status:** Accepted
- **Date:** 2026-12-14, updated 2026-12-20

## Context

[0004](0004-network-transparency-and-failure.md), rule 3 promises that "a server executes each request at most once and can replay its reply", and that every operation that may cross the network carries a deadline. The M2 call-language records give the wire form of both. Every IPC (inter-process communication) request carries a deadline and a 16-octet request ID (identifier). The ID is opaque, compared only for equality, reused by a retry, and all zero only when the kernel sends ([0064](0064-the-call-header-and-wire-encoding.md), rule 5). On a node a deadline is an absolute value of the virtual count, 0 for none. Between nodes it is the nanoseconds remaining ([0051](0051-scheduling-timers-and-deadlines.md), rule 5; [0064](0064-the-call-header-and-wire-encoding.md), rule 12). Network servers translate headers and never parse bodies, and never change a request ID ([0064](0064-the-call-header-and-wire-encoding.md), rule 13). Errors carry one of four outcomes and a disposition, and `aspis.rpc` 1.0 already has `overloaded` (refused, disposition 1, "retry later with the same request ID", with `retry_after`), `deadline_passed` and `request_id_conflict` ([0065](0065-typed-errors-and-minor-versions-on-the-wire.md), rules 5 and 6; [the system errors](../design/call-language.md#the-system-errors)). The reply and error-reply flag `replayed` marks an answer from the cache, and failed errors are cached like replies ([Outcomes](../design/call-language.md#outcomes)).

What is left is the runtime behind that wire form. The [design backlog, D38](../design/design-backlog.md#m3-node-user-space-and-the-entropy-gate) and the call-language note's [L04](../design/call-language.md#l04-request-ids-the-reply-cache-and-default-deadlines) ask how request IDs stay unique before the entropy gate and after `fork`, who keeps the reply cache and for how long, what deadline network server A gives a call that has none, whether it allows for the round trip, and how deadlines pass through nested calls. [L23](../design/call-language.md#l23-error-size-limits-and-free-text) and [L24](../design/call-language.md#l24-per-session-defaults) ask whether the error envelope's bounds and the per-session defaults are right. C18 builds all of it ([build plan](../design/build-plan.md)).

Several facts shape the answers:

- **A request ID must be unique per caller, not per session.** A server keys its cache by badge and request ID. But network server B calls a manager through one session's badged capability for every holder of a proxy of that session, on any node ([Sessions, badges and proxies](../design/call-language.md#sessions-badges-and-proxies)). Moving a session capability gives its badge to another process ([0066](0066-capability-parameters-and-server-streams.md), rule 5). `fork` copies the capability table ([0012](0012-posix-compatibility-layer.md), rule 4), so parent and child hold the same badges. A counter per session or per badge, the backlog's option, fails all three. Network server A may not rewrite IDs to fix them.
- **Nothing needs randomness before the gate** ([0021](0021-entropy-before-keys.md), rule 3), so an ID made before the entropy service is seeded can't be random. A random value per request would also cost a DRBG (deterministic random bit generator) call on every IPC call.
- **A passive server never waits.** The PDP (policy decision point), the entropy service and the network server's call threads are passive, and a passive server "answers every call without waiting for an event" ([0051](0051-scheduling-timers-and-deadlines.md), rule 3). So a retry that arrives while its original still runs can't be parked to wait for the original's reply.
- **A badge proves a session only if the manager keeps its unbadged endpoint to itself.** Any holder of an unbadged endpoint capability can mint any badge ([0049](0049-capability-spaces-rights-and-revocation.md), rule 3). The cache's key inherits that duty.
- **A finite cache keeps "at most once" only if no valid retry can arrive after an entry is dropped.** 0064, rule 5 said only that a retry reuses the request ID. If a retry also reuses the deadline, no valid retry arrives after the deadline, and an entry can go then.

The options considered, from the research for M3:

- **Request IDs.** A per-process prefix with a counter, the prefix written by the spawner, as Linux's `AT_RANDOM` gives every process 16 random bytes at `exec`. A counter per session or per badge. 128 random bits per request. A prefix derived from the process's object ID, which processes don't have in M3 ([0050](0050-ids-for-kernel-objects.md), rule 6). DCE (Distributed Computing Environment) connectionless RPC (remote procedure call), descended from Apollo's NCS (Network Computing System), uses the first shape: "Together, the activity UUID and the sequence number uniquely identify a remote procedure call" (C706, chapter 12), where a UUID is a universally unique identifier. ONC (Open Network Computing) RPC's `xid` is only for "matching reply messages with call messages or for servers detecting retransmissions" (RFC 5531, section 9).
- **Who keeps the cache.** The manager's generated server runtime, which knows from each method's metadata which methods are idempotent and owns the session table; network server B alone, which never parses bodies and can't tell; both; or no cache, which breaks 0004, rule 3. NFSv4.1 (Network File System version 4.1) and DCE keep at-most-once state at the server.
- **A duplicate of a running request.** Park it until the original finishes, or refuse it at once. NFSv4.1 refuses: "The replier SHOULD deal with the issue by returning NFS4ERR_DELAY" (RFC 8881, section 2.10.6.2).
- **How long a reply is kept.** Until the request's deadline plus an allowance; a fixed window per entry, as ONC duplicate-request caches do and as Stripe keeps idempotency keys for at least 24 hours; NFSv4.1's slots and sequence IDs, which need a request ID that isn't opaque and so an edit of 0064, rule 5; or the session's life with least-recently-used eviction, which silently re-runs a late retry.
- **Nested deadlines.** gRPC, Google's open-source RPC framework, propagates a deadline to outgoing calls by default in Java and Go, and only when enabled in C++. By default it sets no deadline at all.
- **A default and a round-trip allowance for network server A.** A node default with a per-channel default; a per-method IDL (interface definition language) attribute, which could come later; or refusing remote calls without a deadline, which breaks [0004](0004-network-transparency-and-failure.md), rule 2. For the round trip: none, as gRPC; or A subtracts QUIC's smoothed RTT (round-trip time), "an exponentially weighted moving average of an endpoint's RTT samples" (RFC 9002, section 5.3).

On 2026-12-14 the project owner accepted the recommendation for each question:

- a per-process prefix and counter, re-keyed by `fork`;
- the reply cache in each manager's runtime, with a SHA3-256 digest (the 256-bit function of the SHA-3 family of Secure Hash Algorithms) of each request, and a running duplicate refused by `overloaded`;
- retention until the deadline plus an allowance, 60 seconds for calls with no deadline, per-badge bounds and refusal when full, with an in-place edit of 0064, rule 5;
- deadlines clamped through nested calls, with explicit detach, and requests already past their deadline dropped;
- a 30-second node default in network server A, per-channel defaults, and the smoothed RTT subtracted;
- L23's and L24's values kept, with the cache's bounds added.

This record edits [0064](0064-the-call-header-and-wire-encoding.md), rule 5 in the same change: "reused by a retry" becomes "a retry reuses it and its deadline", citing rule 5 here. The [call-language specification](../design/call-language.md) holds the mechanism. Claude drafted this record from the owner's decisions.

## Decision

1. **A request ID is a per-process prefix and a counter.**
   - A client makes each request ID from an 8-octet prefix, the same for every call the process makes, and an 8-octet counter that starts at 1. Since the counter is never 0, an ID is never all zero, which only the kernel's requests are.
   - The spawner writes the prefix in the startup block's REQUEST_ID_PREFIX record, type 10, which the block's minor 1.1 adds (C19a; [the startup block](../design/kernel-specification.md#the-startup-block)). The kernel writes the root server's.
   - The runtime takes the prefix as an input, so C18 doesn't wait for C19a. C18's tests supply one until the record exists. No server runs on the runtime before C19, which needs both chunks.
   - Before the entropy gate ([0021](0021-entropy-before-keys.md), rule 2), the prefix is a tagged spawn number: unique on its node for the boot, marked as not random, and made without randomness ([0021](0021-entropy-before-keys.md), rule 3). After the gate, it is 64 random bits from the spawner's generator ([0021](0021-entropy-before-keys.md), rule 7). The tag's layout is the kernel specification's (C19a).
   - A process started before the gate gets a new, random prefix when it is named, in the same in-place write that gives it its ID ([kernel specification K67](../design/kernel-specification.md#k67-a-process-named-after-it-starts)). Its runtime uses the new prefix for new calls. A retry keeps the ID it was first sent with, which stays unique.
   - `fork` gives the child a new prefix.
   - This is a client convention. Servers still treat request IDs as opaque, compared only for equality ([0064](0064-the-call-header-and-wire-encoding.md), rule 5).
2. **Each manager's server runtime keeps the reply cache**, keyed by badge and request ID.
   - It caches the methods that are neither `[idempotent]` nor `[readonly]`. An entry holds a SHA3-256 digest, from `aspis-crypto` ([0069](0069-cryptography-libraries.md), rule 2), of the method number and the request's octets, and then the reply or the failed error. A request whose ID matches an entry but whose digest doesn't is refused with `request_id_conflict`. A replayed answer sets `replayed`.
   - It never caches refused errors, since nothing ran, nor requests the kernel sends, nor protocol methods ([0064](0064-the-call-header-and-wire-encoding.md), rules 8 and 9).
   - A one-way method has no reply, so its entry records only that the request was seen. A resent one-way request doesn't run twice.
   - A cached reply that carries capabilities keeps a derived copy of each, so a replay hands back the same objects. A cached reply that spilled keeps its own memory object ([0064](0064-the-call-header-and-wire-encoding.md), rule 11). So the per-session spill buffer that the call-language specification allows as an optimization serves only methods whose replies aren't cached.
3. **A duplicate of a request that is still running is refused at once** with `overloaded`: outcome refused, disposition 1, with `retry_after`. NFSv4.1 answers NFS4ERR_DELAY in the same case. The duplicate itself didn't run, so "refused" is true of it. A client that then gives up reports the call's outcome as indeterminate, since the original may have run. No server holds a duplicate's reply capability, so passive servers keep [0051](0051-scheduling-timers-and-deadlines.md), rule 3.
4. **A cached reply is kept until the request's deadline passes, plus an allowance.**
   - The allowance covers the difference between the deadline a network server rebuilds and the client's own. Its value is C18's.
   - A call with no deadline keeps its reply for a fixed window after the reply, starting at 60 seconds.
   - Per-badge bounds cap a badge's entries and their octets. How the capability copies an entry keeps count against them is C18's. When a badge's cache is full of entries that haven't expired, the runtime refuses new calls of cached methods with `overloaded` and a `retry_after` set to when the oldest entry expires. It never evicts a live entry.
   - `aspis.rpc` 1.0 has everything this needs. No new minor is needed.
5. **A retry reuses the request ID and the deadline** of the call it repeats. [0064](0064-the-call-header-and-wire-encoding.md), rule 5 says so. No valid retry arrives after the deadline: the caller's kernel call has timed out by then, and network server A fails it locally.
6. **Deadlines pass through nested calls.**
   - The server runtime remembers the request each thread is serving. An outgoing call the thread makes defaults to that request's deadline, and an explicit deadline is clamped to the earlier of the two.
   - Work that rightly outlives the request, such as a write-back, detaches explicitly, and then carries its own deadline or none.
   - A server drops, without dispatching, a request whose deadline has already passed when it is received. It sends nothing, since the caller's call has already timed out ([0054](0054-ipc-endpoints.md), rule 5) and its reply capability is no longer valid.
   - On a node the deadline passes unchanged, since the node has one virtual count. Between nodes the network servers convert it ([0064](0064-the-call-header-and-wire-encoding.md), rule 13).
7. **Network server A gives a call with no deadline a default, and allows for the round trip.**
   - A gives a call that reaches it with no deadline a configurable node default, starting at 30 seconds. A client's binding may set a per-channel default instead. A refuses nothing for lacking a deadline, so a client still can't tell a proxy from a local endpoint ([0004](0004-network-transparency-and-failure.md), rule 2).
   - Before sending, A subtracts the connection's smoothed RTT (RFC 9002, section 5.3) from the time remaining. When nothing is left, A fails the call locally with `deadline_passed`, outcome unreachable, which is safe to retry.
   - Network server B adds no allowance of its own, since A has subtracted the round trip.
   - C29 sets the values from its measurements.
8. **The error envelope's bounds and the per-session defaults stay** as the call-language specification gives them: an envelope of at most 768 octets, a cause depth of 3, and no free text ([0065](0065-typed-errors-and-minor-versions-on-the-wire.md), rule 4); 256 imports, 64 badges and 16 streams per session, 60 seconds of idle rundown, and a 64 KiB floor for the QUIC window. L24's table gains the reply cache's per-badge bounds and its 60-second window.

The life of one cache entry, for a cached method:

```mermaid
stateDiagram-v2
    direction LR
    [*] --> Running: first request, room in the badge's bounds
    [*] --> [*]: badge's bounds full, refused with overloaded
    Running --> Running: duplicate, refused with overloaded
    Running --> Done: reply or failed error
    Running --> [*]: refused error, nothing kept
    Done --> Done: duplicate, same digest, replayed
    Done --> Done: same ID, other digest, request_id_conflict
    Done --> [*]: deadline and allowance passed, or the window ended
```

## Consequences

- **D38 and L04 are settled**, with L23 and L24 for M3: request IDs by rule 1, the reply cache by rules 2 to 5, nested deadlines by rule 6, network server A's default and the round-trip allowance by rule 7, and the bounds by rule 8.
- **The call-language specification changes to match**, in the same change. "The IPC request" says how IDs are made. A new subsection, ["The reply cache"](../design/call-language.md#the-reply-cache), follows "Outcomes", with rules 2 to 4. "Spilling" limits the per-session spill buffer to uncached methods. A new subsection, ["Deadlines in nested calls"](../design/call-language.md#deadlines-in-nested-calls), gives rule 6. "What network servers translate" gives rule 7 in network server A's step 2 and B's step 2. L24's table gains the cache's bounds.
- **The startup block gains a record.** REQUEST_ID_PREFIX is type 10 of the startup block's minor 1.1, which C19a builds with the block's other new records. The minor keeps a worst-case block within one page, and a test checks it. Spawners after the gate need randomness for every spawn, which their own generator supplies.
- **idl-rt's server types grow.** A server's `Request` and `Ctx` gain the request ID and the deadline, so that rule 6 can work (C18).
- **Early servers keep a guessable prefix in M3.** A process started before the gate is named only when it can be named normally, after the key service reports the node's authority ([0050](0050-ids-for-kernel-objects.md), rule 6). M3 has no node authority, so its early servers keep their tagged spawn numbers for the boot. Their IDs stay unique on the node. But a co-holder of the same badge who could guess an ID and send the same octets would get a cached reply. A deterministic prefix is unique only on its node in its boot. Whether a process that still holds one may call across nodes is open, for C29, which brings the network server.
- **"At most once" for a call with no deadline holds only within its window.** A client that retries such a call after the 60-second window, or after network server A's default has passed, may run it twice: A gives each retry a fresh default, so the manager's entry may have expired. A client that needs the guarantee for longer sets a deadline. How generated bindings and network server A keep such retries inside the window is open, for C18 and C29.
- **The digest is SHA3-256,** by the project owner's decision of 2026-12-14: [0003](0003-hybrid-post-quantum-cryptography.md), rule 3 names the SHA-3 family for hashing in constructs ASPIS defines. The store's block checksum is SHA3-256 for the same reason ([0077](0077-the-object-store-and-the-storage-servers.md), rule 5).
- **Idempotent methods aren't cached.** NFSv4.1 caches even idempotent writes, so that an old copy can't land after a newer one. ASPIS leaves that hazard to a method's author, who doesn't mark an order-sensitive write `[idempotent]`.
- **A retried `session_dup` may mint a second badge**, since protocol methods aren't cached. The extra badge ends at idle rundown or with the session.
- **A restarted manager starts with an empty cache.** It answers the old badges `session_ended`, refused, so nothing runs twice. That holds because a new instance never mints a badge an earlier one minted; how it avoids them is C73's ([0082](0082-supervision-of-system-servers.md), rule 4). If C73 ever restores a manager's session table across a restart, it restores the reply cache with it, or ends those sessions.
- **`fork` re-keys the prefix** (rule 1), and duplicates each owned session rather than sharing its badge. The process server builds both in C41 ([design backlog, D95](../design/design-backlog.md#m6-a-console-you-can-log-in-to); [kernel specification K10](../design/kernel-specification.md#k10-what-fork-copies)).
- **A manager never hands out its unbadged endpoint capability.** The cache's key, like every decision a server makes from a badge, is only as good as that.
- **Still open, each with its owner:** the cache's per-badge bounds and the retention allowance (C18, in L24's table); the tag's layout and the record's (C19a); network server A's default, its per-channel defaults and whether a deterministic prefix may cross nodes (C29); keeping retries of calls with no deadline inside the window (C18 and C29); `fork`'s re-keying (C41). L23's and L24's values may still be tuned by C18's and C29's measurements, through a minor of `aspis.rpc` (L23) or an edit of the specification (L24).

## References

- [0003](0003-hybrid-post-quantum-cryptography.md), [0004](0004-network-transparency-and-failure.md), [0012](0012-posix-compatibility-layer.md), [0021](0021-entropy-before-keys.md), [0049](0049-capability-spaces-rights-and-revocation.md), [0050](0050-ids-for-kernel-objects.md), [0051](0051-scheduling-timers-and-deadlines.md), [0054](0054-ipc-endpoints.md), [0064](0064-the-call-header-and-wire-encoding.md), [0065](0065-typed-errors-and-minor-versions-on-the-wire.md), [0066](0066-capability-parameters-and-server-streams.md)
- [0082](0082-supervision-of-system-servers.md)
- [The call-language specification](../design/call-language.md): [The IPC request](../design/call-language.md#the-ipc-request), [Spilling](../design/call-language.md#spilling), [What network servers translate](../design/call-language.md#what-network-servers-translate), [Outcomes](../design/call-language.md#outcomes), [The system errors](../design/call-language.md#the-system-errors), [Stream limits and rundown](../design/call-language.md#stream-limits-and-rundown); [L04](../design/call-language.md#l04-request-ids-the-reply-cache-and-default-deadlines), [L23](../design/call-language.md#l23-error-size-limits-and-free-text), [L24](../design/call-language.md#l24-per-session-defaults)
- [The kernel specification](../design/kernel-specification.md): [The startup block](../design/kernel-specification.md#the-startup-block), [K10](../design/kernel-specification.md#k10-what-fork-copies), [K67](../design/kernel-specification.md#k67-a-process-named-after-it-starts)
- [Design backlog](../design/design-backlog.md): [D38](../design/design-backlog.md#m3-node-user-space-and-the-entropy-gate), [D95](../design/design-backlog.md#m6-a-console-you-can-log-in-to)
- The Open Group, [*DCE 1.1: Remote Procedure Call*](https://pubs.opengroup.org/onlinepubs/9629399/), C706, 1997: [chapter 12, "RPC PDU Encodings"](https://pubs.opengroup.org/onlinepubs/9629399/chap12.htm), where a PDU is a protocol data unit (the activity UUID, sequence number and server boot time)
- [RFC 5531, *RPC: Remote Procedure Call Protocol Specification Version 2*](https://www.rfc-editor.org/rfc/rfc5531), May 2009, section 9 (the transaction ID). RFC 9289 updates it for RPC over TLS (Transport Layer Security), which doesn't change the transaction ID.
- [RFC 8881, *Network File System (NFS) Version 4 Minor Version 1 Protocol*](https://www.rfc-editor.org/rfc/rfc8881), August 2020, [section 2.10.6](https://www.rfc-editor.org/rfc/rfc8881#section-2.10.6) (exactly-once semantics, the reply cache and NFS4ERR_DELAY)
- [RFC 9002, *QUIC Loss Detection and Congestion Control*](https://www.rfc-editor.org/rfc/rfc9002), May 2021, [section 5.3](https://www.rfc-editor.org/rfc/rfc9002#section-5.3) (smoothed RTT)
- gRPC, ["Deadlines"](https://grpc.io/docs/guides/deadlines/) (propagation and the default)
- Stripe, ["Idempotent requests"](https://docs.stripe.com/api/idempotent_requests) (keys kept for at least 24 hours)
- Linux man-pages, [`getauxval(3)`](https://man7.org/linux/man-pages/man3/getauxval.3.html) (`AT_RANDOM`)
