<!-- SPDX-FileCopyrightText: 2026 Nicole Roy -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# 0071. The call runtime: request IDs, the reply cache and deadlines

- **Status:** Accepted
- **Date:** 2026-12-14, updated 2026-12-23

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

On 2026-12-20, while C18 was built, the project owner changed two of these, and one rule of [0066](0066-capability-parameters-and-server-streams.md):

- a reply may be forgotten as soon as a caller on the same node has it, with a client that never reuses a request ID once an answer came back (rules 4 and 5);
- a request already past its deadline is answered, never dropped (rule 6);
- in M3 no manager runs down idle sessions (0066, rule 5).

On 2026-12-21 the project owner decided two more questions:

- a cached answer whose deadline is more than 60 seconds ahead counts only against its own client's room (rule 4);
- the rule that an answer spends its request ID stays as decided on 2026-12-20, though it limits what the C library may retry ([0012](0012-posix-compatibility-layer.md), rule 7). C29 decides whether its network server may let a client send the same ID again (rule 5).

The same day the project owner accepted these values, which C18 had chosen: a retry of a call with no deadline is withdrawn 55 seconds after the first send (rule 5); a duplicate of a running request is told to come back in 1 millisecond (rule 3); a runtime retries by itself at most three times; and the reply cache's cells hold 960 octets, at most 16 for a badge and 32 for a grant, with at most 32 marks of one-way requests for a grant (rule 8; [L24](../design/call-language.md#l24-per-session-defaults)).

This record edits [0064](0064-the-call-header-and-wire-encoding.md), rule 5 in the same change: "reused by a retry" becomes "a retry reuses it and its deadline", citing rule 5 here. The [call-language specification](../design/call-language.md) holds the mechanism. Claude drafted this record from the owner's decisions.

## Decision

1. **A request ID is a per-process prefix and a counter.**
   - A client makes each request ID from an 8-octet prefix, the same for every call the process makes, and an 8-octet counter that starts at 1. Since the counter is never 0, an ID is never all zero, which only the kernel's requests are.
   - The spawner writes the prefix in the startup block's REQUEST_ID_PREFIX record, type 10, which the block's minor 1.1 adds (C19a; [the startup block](../design/kernel-specification.md#the-startup-block)). The kernel writes the root server's.
   - The runtime takes the prefix as an input, so C18 doesn't wait for C19a. C18's tests supply one until the record exists. No server runs on the runtime before C19, which needs both chunks.
   - Before the entropy gate ([0021](0021-entropy-before-keys.md), rule 2), the prefix is a tagged spawn number: unique on its node for the boot, marked as not random, and made without randomness ([0021](0021-entropy-before-keys.md), rule 3). After the gate, it is 64 random bits from the spawner's generator ([0021](0021-entropy-before-keys.md), rule 7). The tag's layout is the kernel specification's ([K91](../design/kernel-specification.md#k91-the-startup-blocks-minor-11)).
   - A process started before the gate gets a new, random prefix when it is named, in the same in-place write that gives it its ID ([kernel specification K67](../design/kernel-specification.md#k67-a-process-named-after-it-starts)). Its runtime uses the new prefix for new calls. A retry keeps the ID it was first sent with, which stays unique.
   - `fork` gives the child a new prefix.
   - This is a client convention. Servers still treat request IDs as opaque, compared only for equality ([0064](0064-the-call-header-and-wire-encoding.md), rule 5).
2. **Each manager's server runtime keeps the reply cache**, keyed by badge and request ID.
   - It caches the methods that are neither `[idempotent]` nor `[readonly]`. An entry holds a SHA3-256 digest, from `aspis-crypto` ([0069](0069-cryptography-libraries.md), rule 2), of the method number, the number of capabilities and the request's body as the method reads it, after a spilled body is copied; never the header, since a retry may carry other extensions or spill differently. Then it holds the reply or the failed error. A request whose ID matches an entry but whose digest doesn't is refused with `request_id_conflict`. A replayed answer sets `replayed`.
   - It never caches refused errors, since nothing ran, nor requests the kernel sends, nor protocol methods ([0064](0064-the-call-header-and-wire-encoding.md), rules 8 and 9).
   - A one-way method has no reply, so its entry records only that the request was seen. A resent one-way request doesn't run twice.
   - A cached reply that carries capabilities keeps a derived copy of each, so a replay hands back the same objects. A cached reply that spilled keeps its own memory object ([0064](0064-the-call-header-and-wire-encoding.md), rule 11). So the reused spill buffers that the call-language specification allows as an optimization serve only methods whose replies aren't cached.
3. **A duplicate of a request that is still running is refused at once** with `overloaded`: outcome refused, disposition 1, with `retry_after`. NFSv4.1 answers NFS4ERR_DELAY in the same case. The duplicate itself didn't run, so "refused" is true of it. A client that then gives up reports the call's outcome as indeterminate, since the original may have run. No server holds a duplicate's reply capability, so passive servers keep [0051](0051-scheduling-timers-and-deadlines.md), rule 3.
4. **A cached reply is kept until the request's deadline passes, plus an allowance.**
   - The allowance covers the difference between the deadline a network server rebuilds and the client's own. It is 1 second (C18).
   - A call with no deadline keeps its reply for a fixed window after the reply, starting at 60 seconds.
   - Per-badge bounds cap a badge's entries and their octets. The bounds are kept for each grant as well as for each badge, so no client can use up another's room, and a capability an entry keeps counts against its session's grant (C18; [Stream limits and rundown](../design/call-language.md#stream-limits-and-rundown)). When a badge's cache is full of entries that haven't expired, the runtime refuses new calls of cached methods with `overloaded` and a `retry_after` set to when the oldest entry expires. It never evicts a live entry.
   - **An entry may go as soon as its caller has the answer.** When the kernel confirms that the reply reached a caller on the same node, the runtime frees the entry at once. It keeps the entry for the full time when the session is remote, for a one-way request, which no caller confirms, and whenever it can't tell that the reply arrived. Rule 5's first bullet is what makes this safe.
   - **A session exported to another node** reaches its manager through the network server of the manager's own node, a caller on the same node. So the kernel's word says only that the network server has the reply, which may still be lost between the nodes. A client that then gets no answer may send the ID again (rule 5), and the method would run a second time. **Freeing an entry early is therefore not safe for an exported session.** So the manager is told before the session leaves its node: the network server sends `session_exported` on the badge that goes ([0064](0064-the-call-header-and-wire-encoding.md), rule 8). From then on the manager keeps every answer on that badge for the full time, as it keeps a remote session's. The other badges of the session stay as they were. A session whose manager doesn't take the message doesn't leave its node (C29).
   - **An entry whose deadline is more than 60 seconds ahead counts only against the room kept for its grant**, never the room for entries that grants share. So a client can't hold the shared room for entries longer than the window, whatever deadline it writes. The rule covers entries, not the capabilities they keep. Those count against their grant's own limit, at most 4, and beyond the first of them use slots that grants share, for as long as the entry stays.
   - `aspis.rpc` 1.0 has everything this needs. No new minor is needed.
5. **A retry reuses the request ID and the deadline** of the call it repeats. [0064](0064-the-call-header-and-wire-encoding.md), rule 5 says so. No valid retry arrives after the deadline: the caller's kernel call has timed out by then, and network server A fails it locally.
   - **No ID is sent again once an answer came back for it**, even one the client can't read, except an answer that says nothing ran: a refused or unreachable error. A reply can arrive and still be of no use, as when the kernel drops capabilities that don't fit and tells only the receiver. A client that breaks this rule can only make its own request run twice. An indeterminate envelope is an answer too, so its advice to retry later means a new ID in protocol version 1 ([Request IDs](../design/call-language.md#request-ids)). That holds for an answer that a network server gives as well, and a network server never sends an ID again by itself after one (C29). The generated bindings and C18's runtime keep it ([Request IDs](../design/call-language.md#request-ids)).
   - **A retry of a call with no deadline** keeps 0 in its header, and is sent with a kernel deadline 55 seconds after the ID was first sent. So the kernel withdraws a retry still queued then, before the server's 60-second window ends (C18). Between nodes, network server A remembers such an ID for 60 seconds from the first sending, and a retry gets what is left of the first one's default deadline (rule 7), never a new one. So no retry reaches the manager after its entry is gone (C29).
6. **Deadlines pass through nested calls.**
   - The server runtime remembers the request each thread is serving. An outgoing call the thread makes defaults to that request's deadline, and an explicit deadline is clamped to the earlier of the two.
   - Work that rightly outlives the request, such as a write-back, detaches explicitly, and then carries its own deadline or none.
   - A server never dispatches a request whose deadline had already passed when it was received. It answers `overloaded`, outcome refused, with disposition 0, "don't retry", and no `retry_after`, since no valid retry can arrive after the deadline (rule 5). An honest caller has usually timed out, and the answer goes nowhere. A caller whose deadline was false, or whose kernel timer was late, is still waiting, and a call left unanswered would keep the server's reply object in use ([0054](0054-ipc-endpoints.md), rule 5).
   - On a node the deadline passes unchanged, since the node has one virtual count. Between nodes the network servers convert it ([0064](0064-the-call-header-and-wire-encoding.md), rule 13).
7. **Network server A gives a call with no deadline a default, and allows for the round trip.**
   - A gives a call that reaches it with no deadline a configurable node default, starting at 30 seconds. A client's binding may set a per-channel default instead. A refuses nothing for lacking a deadline, so a client still can't tell a proxy from a local endpoint ([0004](0004-network-transparency-and-failure.md), rule 2).
   - Before sending, A subtracts the connection's smoothed RTT (RFC 9002, section 5.3) from the time remaining. When nothing is left, A fails the call locally with `deadline_passed`, outcome unreachable, which is safe to retry.
   - Network server B adds no allowance of its own, since A has subtracted the round trip.
   - C29 sets the values from its measurements.
8. **The error envelope's bounds and the per-session defaults stay** as the call-language specification gives them: an envelope of at most 768 octets, a cause depth of 3, and no free text ([0065](0065-typed-errors-and-minor-versions-on-the-wire.md), rule 4); 256 imports, 64 badges and 16 streams per session, 60 seconds of a stream's idle rundown, and a 64 KiB floor for the QUIC window. L24's table gains the reply cache's bounds, for each badge and each grant, its 1-second allowance and its 60-second window. A server may declare fewer badges a session than 64, and it declares limits for each grant, which must add up to what its capability space and memory hold (C18).

The life of one cache entry, for a cached method:

```mermaid
stateDiagram-v2
    direction LR
    [*] --> Running: first request, room in the bounds
    [*] --> [*]: bounds full, refused with overloaded
    [*] --> [*]: deadline passed, refused, don't retry
    Running --> Running: duplicate, refused with overloaded
    Running --> Done: reply or failed error
    Running --> [*]: refused error, nothing kept
    Done --> Done: duplicate, same digest, replayed
    Done --> Done: same ID, other digest, request_id_conflict
    Done --> [*]: deadline and allowance passed, or the window ended
    Done --> [*]: a caller on the same node has the reply
```

## Consequences

- **D38 and L04 are settled**, with L23 and L24 for M3: request IDs by rule 1, the reply cache by rules 2 to 5, nested deadlines by rule 6, network server A's default and the round-trip allowance by rule 7, and the bounds by rule 8.
- **The call-language specification changes to match**, in the same change. "The IPC request" says how IDs are made. A new subsection, ["The reply cache"](../design/call-language.md#the-reply-cache), follows "Outcomes", with rules 2 to 4. "Spilling" limits the reused spill buffers to uncached methods. A new subsection, ["Deadlines in nested calls"](../design/call-language.md#deadlines-in-nested-calls), gives rule 6. "What network servers translate" gives rule 7 in network server A's step 2 and B's step 2. L24's table gains the cache's bounds.
- **The startup block gains a record.** REQUEST_ID_PREFIX is type 10 of the startup block's minor 1.1, which C19a builds with the block's other new records. The minor keeps a worst-case block within one page, and a test checks it. Spawners after the gate need randomness for every spawn, which their own generator supplies.
- **idl-rt's server types grow.** A server's `Request` and `Ctx` gain the request ID and the deadline, so that rule 6 can work (C18).
- **Early servers keep a guessable prefix in M3.** A process started before the gate is named only when it can be named normally, after the key service reports the node's authority ([0050](0050-ids-for-kernel-objects.md), rule 6). M3 has no node authority, so its early servers keep their tagged spawn numbers for the boot. Their IDs stay unique on the node. But a co-holder of the same badge who could guess an ID and send the same octets would get a cached reply. A deterministic prefix is unique only on its node in its boot. So a process that still holds one can't call across nodes: network server A refuses an ID with the tag `SPWN` as `unreachable`, and nothing is sent (C29).
- **"At most once" for a call with no deadline holds only within its window.** A client that retries such a call after the 60-second window, or after network server A's default has passed, may run it twice. A client that needs the guarantee for longer sets a deadline. C18's bindings send every retry of such a call with a kernel deadline 55 seconds after its first send (rule 5). Network server A gives them no new time (rule 5).
- **The digest is SHA3-256,** by the project owner's decision of 2026-12-14: [0003](0003-hybrid-post-quantum-cryptography.md), rule 3 names the SHA-3 family for hashing in constructs ASPIS defines. The store makes its block keys with SHA3-256 for the same reason ([0077](0077-the-object-store-and-the-storage-servers.md), rule 5).
- **Idempotent methods aren't cached.** NFSv4.1 caches even idempotent writes, so that an old copy can't land after a newer one. ASPIS leaves that hazard to a method's author, who doesn't mark an order-sensitive write `[idempotent]`.
- **A retried `session_dup` may mint a second badge**, since protocol methods aren't cached. The extra badge ends with the next message when the kernel says that nobody got the answer that gave it (C18), and otherwise with the session: in M3, at the latest when its grant's sessions end ([0066](0066-capability-parameters-and-server-streams.md), rule 5).
- **A restarted manager starts with an empty cache.** It answers the old badges `session_ended`, refused, so nothing runs twice. That holds because a new instance never mints a badge an earlier one minted; the run's number, which each badge carries, keeps them apart ([0082](0082-supervision-of-system-servers.md), rule 4). If a later chunk ever restores a manager's session table across a restart, it restores the reply cache with it, or ends those sessions.
- **`fork` re-keys the prefix** (rule 1), and duplicates each owned session rather than sharing its badge. The process server builds both in C41 ([design backlog, D95](../design/design-backlog.md#m6-a-console-you-can-log-in-to); [kernel specification K10](../design/kernel-specification.md#k10-what-fork-copies)).
- **A manager never hands out its unbadged endpoint capability.** The cache's key, like every decision a server makes from a badge, is only as good as that.
- **Still open, each with its owner:** network server A's per-channel defaults, which nothing sets yet, and whether 30 seconds is right, which C29 measures on the target; `fork`'s re-keying (C41). L23's and L24's values may still be tuned by C18's and C29's measurements, through a minor of `aspis.rpc` (L23) or an edit of the specification (L24).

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
