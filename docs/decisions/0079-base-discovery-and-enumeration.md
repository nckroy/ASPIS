<!-- SPDX-FileCopyrightText: 2026 Nicole Roy -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# 0079. Base discovery and enumeration

- **Status:** Accepted
- **Date:** 2026-12-14, updated 2026-12-22

## Context

Two accepted records say what discovery must do, but not how. [0014](0014-versioned-object-apis.md), rule 5 has every object that has an identifier (ID) implement a base interface for discovery. That interface reports the object's interfaces and versions, its type, its attributes, its publisher and its catalog entry. [0028](0028-discovery-and-realm-catalog.md), rule 1 has every manager implement an enumeration interface. It lists the manager's objects a page at a time, only to callers allowed to see them, and notifies watchers of changes. Rule 2 sends the catalog's requests for everything it doesn't list eagerly to "the collection's manager". The [design backlog](../design/design-backlog.md#m3-node-user-space-and-the-entropy-gate) asks for the form:

- **D53** asks for the base interface's name, ID and methods. It also asks whether calling it needs a bind and a token, and how an object whose manager holds no policy for it answers.
- **D54** asks what a collection is. It also asks for page tokens, ordering and consistency under change, filtering by visibility, and the identity a delegated enumeration runs under.

The call-language specification carries the same two gaps: [L19](../design/call-language.md#l19-base-discovery-and-enumeration-interfaces) asks for the interfaces, and [L18](../design/call-language.md#l18-stream-history-and-replicas) asks how much history a stream keeps. C23, the name service and the object-manager framework, builds the answers ([build plan](../design/build-plan.md)).

Accepted records constrain the answers:

- **Only objects that have an ID** answer the base interface and are reached by enumeration. The server that presents an object answers for it ([0050](0050-ids-for-kernel-objects.md), rules 2 and 7).
- **`0x0002` is held for `aspis.base`** in [0070](0070-the-object-id-format.md)'s well-known table (rule 5). The same change edits the table to hold `0x020f` for `aspis.collection` and `0x0210` for `aspis.directory`.
- **A bind is how a client reaches an interface** ([0014](0014-versioned-object-apis.md), rule 4). A bind is a call of `aspis.bind/1` on a badged bind capability ([0072](0072-the-bind-interface-and-bootstrap-binding.md), rule 1). Below the bootstrap line, before a policy decision point (PDP) exists, the root server hands out bind grants, and managers authorize binds from them ([0018](0018-cedar-policy-language.md), rule 5; [0072](0072-the-bind-interface-and-bootstrap-binding.md), rule 4).
- **Discovery is authorized**, as the Cedar action `discover` for the catalog ([0028](0028-discovery-and-realm-catalog.md), rule 8). A resource's parent, such as its directory, comes from its manager ([0018](0018-cedar-policy-language.md), rule 3).
- **Watches are server streams** ([0066](0066-capability-parameters-and-server-streams.md), rules 6 to 8). Every stream method takes `after: u64?`. Positions strictly increase. A lossless stream ends `expired` when history is gone, and sends progress bookmarks past items a filter skips. Locally a client pulls with credit and waits on a readiness eventcount ([0053](0053-eventcounts.md)). Pulls are idempotent, so the server keeps no buffer per client.
- **List, then watch.** The catalog's client lists at a sequence number and then watches from it, "so it misses no change and sees none twice" ([0028](0028-discovery-and-realm-catalog.md), rule 6).
- **The interface definition language (IDL) has no inheritance.** An object implements several interfaces instead ([0067](0067-the-aspis-idl.md), rule 3).
- **Protocol methods aren't Cedar actions.** They ride any session, and `0xFF09` and `0xFF0B` to `0xFFFF` are reserved ([0064](0064-the-call-header-and-wire-encoding.md), rule 8).

Milestone M3 has no node authority. The genesis key comes in M4 (C25), so in M3 only reserved-authority objects have IDs. The node's root directory exists, but has no ID and is reached only by capability ([0050](0050-ids-for-kernel-objects.md), rule 6). M3's name service serves volatile entries and reserved IDs, and named objects are tested on the host with synthetic IDs ([0078](0078-the-realm-namespace-and-path-resolution.md), rule 11).

The options, question by question:

- **The base interface's methods.**
  - One `describe()` serves tools such as a debugger or `ls -l` in one round trip.
  - Several small methods, in the style of the Component Object Model's (COM's) `QueryInterface`, give small replies but cost several round trips.
  - `describe()` plus `supports(interface_req)` adds one question a client often asks alone: whether the object serves an interface version. That is the Distributed Computing Environment's (DCE's) version rule ([0014](0014-versioned-object-apis.md), rule 3) as a single call.
- **Whether calling it needs a bind.**
  - An ordinary bind adds no mechanism, and every introspection is authorized and logged. Its cost is an extra bind for a client that already holds a session.
  - A protocol method on every session would avoid that bind. But its body would be an IDL struct, which mixes the call layer with an interface, and every manager would have to answer it.
  - No authorization would go against [0028](0028-discovery-and-realm-catalog.md), rule 8, and would leak what a realm holds.
- **What a collection is.**
  - The backlog's own option: any object whose manager implements enumeration. Directories are then one case of a general rule.
  - Enumeration only for directories was rejected when 0028 was written ([discovery note §8](../design/extensibility-and-discovery.md#8-open-questions)), and not every set has names.
- **Paging, watching and history.**
  - Kubernetes pages a snapshot at one resource version and keeps a change log for a fixed window: "Clusters using etcd 3 preserve changes in the last 5 minutes by default". A watch older than that gets `410 Gone`, and the client lists again. Snapshot paging needs storage that keeps several versions of each row.
  - Apache CouchDB's `_changes` feed orders documents by their last update. It resumes from `since`, and marks deleted documents `"deleted": true`. "Only the most recent change for a given document is guaranteed to be provided." Its history is the current state plus tombstones.
  - Fuchsia's `fuchsia.io` directory watch sends `EXISTING` events, then `IDLE`, then live changes. It has no position to resume from, which [0066](0066-capability-parameters-and-server-streams.md), rule 6 requires.
- **Who may see a collection's rows.** A permission on the collection, as Unix read permission on a directory works, is cheap, but every name shows. A check per row is fine-grained, but costs a PDP batch per page for every `ls`. A collection may also declare which of the two it uses.
- **Under whose identity the catalog enumerates for a caller.**
  - A referral leaves the client to enumerate under its own session.
  - A Request for Comments (RFC) 8693 token exchange would have the catalog hold a delegated token for every caller.
  - Enumerating under the catalog's own identity, and filtering by the caller's policy, makes the catalog a confused deputy.
- **The object-manager framework.**
  - A library crate on C18's call runtime.
  - Folding it into `idl-rt` would mix the generated bindings' runtime with manager policy.
  - A framework server that proxies to managers would add an interprocess communication (IPC) hop to every call.

Claude drafted this record from the options set out for the project owner, who accepted every recommendation on these questions on 2026-12-14.

## Decision

1. **`aspis.base/1` has two methods: `describe` and `supports`.**
   - Its number is `0x0002`, in [0070](0070-the-object-id-format.md)'s well-known table (rule 5). C23 binds the row. The first manager whose objects have typed attributes publishes 1.0. A published bound never changes, and until then nothing tries this interface's: how many interfaces an object may name, and how long its attributes may be.
   - `describe()` returns the object's ID, class, type and publisher, and its catalog entry if it has one. It also returns the interfaces the object serves, with each one's majors and the highest minor of each. Last come the object's attributes, encoded as its object type's struct ([0067](0067-the-aspis-idl.md), rule 3). The reply names the type, so a generic tool can decode the attributes after fetching the type's IDL ([0014](0014-versioned-object-apis.md), rule 2).
   - `supports(interface_req)` names an interface, a major and a minimum minor. It returns the minor the object serves for that major, or nothing.
   - `aspis.base/1` defines the types `object_info` and `interface_req`. The call-language specification's import example names them. Their fields are in the IDL, `interfaces/aspis/base/v1.idl`.
   - The server that presents the object answers both methods ([0050](0050-ids-for-kernel-objects.md), rule 2).
2. **Calling `aspis.base` needs an ordinary bind.**
   - A client binds to the object with `aspis.base/1`, as it would to any interface ([0014](0014-versioned-object-apis.md), rule 4; [0072](0072-the-bind-interface-and-bootstrap-binding.md), rule 1). Its methods are Cedar actions like any others.
   - A realm-wide default lets any principal that may bind some interface on an object describe it. It is a realm-wide policy ([0018](0018-cedar-policy-language.md), rule 2).
   - An object whose manager holds no grants of its own for it, such as a process that a process manager presents, falls under that default. Policies on its Cedar parent, which its manager supplies, also apply ([0018](0018-cedar-policy-language.md), rule 3).
   - Before a PDP exists, the manager authorizes the bind from the client's bind grant, like any other bind ([0072](0072-the-bind-interface-and-bootstrap-binding.md), rule 4).
3. **A collection is any object with an ID whose manager serves `aspis.collection/1`.**
   - The interface's number is `0x020f`, in [0070](0070-the-object-id-format.md)'s table (rule 5).
   - **A directory reached only by a capability** has no ID, as no directory has one in M3. It serves `aspis.collection/1` all the same, to whoever has a session of that interface on it: the capability is the right. It doesn't serve `aspis.base`, whose answer names the object's ID ([0050](0050-ids-for-kernel-objects.md), rule 7).
   - `list(after_key, limit)` returns a page of rows in key order, starting after `after_key`. A page's last key is where the next page starts.
   - Directories are keyed by name. Other collections are keyed by ID, such as all the processes a process manager holds.
   - Each row carries the member's key, its ID where it has one, and the position of the row's last change. It also says what the member is: an object, a collection such as a directory, a symbolic link or a variant link. Each page carries the collection's current position, which is that of its last change. A manager that gives several collections their positions from one counter never shows that counter, since it would tell a reader that other collections change.
   - `watch(after)` follows changes as a server stream ([0066](0066-capability-parameters-and-server-streams.md), rule 6), as rule 4 describes.
   - The directory interface, `aspis.directory/1` (`0x0210`), builds on it ([0078](0078-the-realm-namespace-and-path-resolution.md)). A directory serves both: `aspis.collection/1` to list and watch its entries, and `aspis.directory/1` for the rest.
4. **Watches are a changes feed.**
   - A collection indexes its rows by the position of their last change, and keeps a tombstone for each deleted row.
   - `watch(after = p)` streams every row that changed after `p` once, at its latest change. Deletions arrive as tombstones. A row's intermediate states are skipped.
   - `watch(after = 0)` streams every live row once, in position order, then follows changes. So one lossless stream can serve as a list and a watch.
   - A client that lists page by page and then watches from the first page's position drops repeats by comparing positions. That gives every collection [0028](0028-discovery-and-realm-catalog.md), rule 6's promise to miss no change and see none twice.
   - History is how long tombstones are kept. Each collection declares a floor, which it may raise. By default, it keeps every tombstone for at least 5 minutes, and it always keeps at least its 1,024 most recent tombstones. A collection held in a fixed table may declare a smaller floor, or none.
   - A stream that is behind the newest purged tombstone ends `expired`, and the client lists again ([0066](0066-capability-parameters-and-server-streams.md), rule 6). A watch opened with such an `after` is refused with the system error `stream_expired`. So is one opened with a position past the current one, which the manager never gave.
   - A stream from 0 reads live rows that may be older than that tombstone. It has missed nothing, so it goes on. It ends `expired` only if another tombstone is purged before it has read everything.
   - A stream that has everything gets a progress bookmark at the current position. So a reader who keeps up is never behind, even when the last change was a deletion whose tombstone is purged.
   - A pull reads the index, so the server keeps only the stream's filter, never a buffer per client ([0066](0066-capability-parameters-and-server-streams.md), rule 8). Watchers wait on the collection's readiness eventcount.
   - A collection's positions never go back, even after its manager restarts, so an old `after` never skips a later change. No position is 0.
     - A stored collection keeps its highest position with its rows.
     - A volatile collection, which lives in its manager's memory alone, takes its positions from the node's virtual count when the manager starts, or from 1 if that is larger, and goes up by one for each change. The count runs faster than a manager can make changes, so a restarted manager starts above every position of its last run.
     - A volatile collection's floor starts at that same position, or at the position of its making if it is made later. So an `after` from before a restart is refused. With a floor of 0 the reader would go on, and keep rows that are gone.
     - The virtual count starts again when the node does. No client outlives that.
5. **Each collection declares who may see its rows** (with the edit of [0028](0028-discovery-and-realm-catalog.md), rule 1).
   - **By a permission on the collection.** Whoever may list the collection sees every row, as Unix read permission on a directory allows. Directories work this way.
   - **Per row.** The rows of each page are checked in one batch ([0019](0019-authzen-decision-protocol.md)), or in several when the page has over 64 ([0085](0085-cedar-schemas-and-the-authzen-profile.md), rule 6, proposed), and rows the caller may not see are left out. Sensitive sets, such as the catalog and process lists, work this way. A watch skips the hidden rows and sends progress bookmarks past them ([0066](0066-capability-parameters-and-server-streams.md), rule 7).
     - A tombstone is shown only to those who could have seen its row. So it keeps what the check needs: the member's ID and its parent.
     - A row that the caller stops being able to see gets no message in a watch, and the next listing leaves it out. To say that it went would say that it is there.
   - Before a PDP exists, the manager's bootstrap authorizer makes both checks from the session's grant ([0072](0072-the-bind-interface-and-bootstrap-binding.md), rule 4).
6. **The catalog answers enumeration by referral** (with the edit of [0028](0028-discovery-and-realm-catalog.md), rule 2).
   - The catalog may be asked to enumerate a collection that it doesn't list eagerly. It then returns the collection's ID and how to reach its manager.
   - The client binds to the collection and enumerates under its own session.
   - The catalog holds no token for a caller and acts for no one. It stays an index. C51 builds it.
7. **A manager library, `aspis-manager`, implements the common parts.**
   - It is a library crate on C18's call runtime. The runtime already keeps the session table and dispatches binds through a pluggable authorizer: the bootstrap authorizer now (C18), and C39's policy enforcement point (PEP) later.
   - `aspis-manager` adds what every manager shares beyond that. It answers `aspis.base` from what the manager says of an object it presents, and implements the pages of rule 3 and the changes feed of rule 4, with its readiness eventcounts.
   - These are two parts that don't know each other, and the library keeps no rows. A manager has its own table or index. For each collection it also keeps the position of the last change, and the lowest position that a reader may go on from.
   - A manager gives the feed all rows of a collection, which costs one pass over them for each answer. With an index (rule 4) it gives only the rows that the answer can hold, and one more. Either way, the rows of one answer are in memory together.
   - C23 builds it, and the name service uses it first. Managers built before it, C83's memory server, C21's entropy service and C22's storage servers, needn't move onto it in M3: none of them lists a set of objects.

## Consequences

- **D53 is settled.** Rule 1 gives the base interface's name, ID and methods. Rule 2 says that calling it needs an ordinary bind and the token or grant every bind carries. It also says how an object answers when its manager holds no policy for it.
- **D54 is settled.** Rule 3 says what a collection is, and gives paging and ordering. Rule 4 gives consistency under change, rule 5 visibility, and rule 6 identity. A referral leaves no delegated enumeration, so D54's question of whose identity it runs under goes away.
- **The call-language questions.** [L19](../design/call-language.md#l19-base-discovery-and-enumeration-interfaces) is settled by rules 1 to 3. [L18](../design/call-language.md#l18-stream-history-and-replicas) is settled for enumeration by rule 4. Its catalog part stays with D112 and C51: how much history the catalog keeps, and whether a stream resumes on another replica.
- **[0028](0028-discovery-and-realm-catalog.md) is edited in place** in the same change. Rule 1 says how a collection decides visibility (rule 5), and rule 2 says that the catalog refers rather than delegates (rule 6). The build plan's C51 row and the discovery and realm notes change with it.
- **One pattern for every manager.** Every set that a manager holds is listed and watched the same way. There are no snapshots, no change logs and no per-client buffers, and a quiet watcher of a stored collection resumes after a restart. One of a volatile collection is told that its position has expired, and lists again.
- **Costs.**
  - Describing an object costs a bind, even for a client that already holds a session to it. A protocol method may be added later, in the reserved numbers, only if profiling shows that binds dominate.
  - Each collection keeps a second index and its tombstones.
  - A collection without a floor can make its readers start again at any time. If it loses tombstones faster than a reader gets through it, a stream from 0 never finishes. Pages by `list` always do.
  - A watch skips a row's intermediate states. That is fine for state, but a watch is no audit trail. Logs are.
  - Per-row collections pay a PDP batch for each page.
  - A referral costs the client a second round trip.
- **What M3 exercises.** In M3 no directory has an ID, because the node has no authority. So a directory serves its collection by capability alone, and the only object that the name service describes is itself, node service `0x8004`. Objects with other IDs are tested on the host with synthetic ones, as [0078](0078-the-realm-namespace-and-path-resolution.md), rule 11 tests named objects.
- **Still open, each with its owner:**
  - the bounds of `aspis.base/1`, which can change until it is published (the first manager whose objects have typed attributes), and those of `aspis.collection/1`, such as a page's few rows (its first real client);
  - checking a collection's rows one by one (rule 5), which nothing builds yet (C39 and C51);
  - when the node services that have reserved IDs and were built before the library, such as the entropy service and the memory server, describe themselves through `aspis.base/1`, as [0014](0014-versioned-object-apis.md), rule 5 asks. No chunk has it yet.
- **Open beyond M3:** the realm default's policy text, which no chunk writes yet (C32, the node PDP, is the first that needs it); the PEP that replaces the bootstrap authorizer (C39); the catalog's referral and its replicas (C51, with D111 to D114).

## References

- [0014. Versioned object APIs](0014-versioned-object-apis.md), rules 2 to 5; [0018. Cedar](0018-cedar-policy-language.md), rules 2, 3 and 5; [0019. AuthZEN](0019-authzen-decision-protocol.md)
- [0027. Applications extend the system](0027-applications-extend-the-system.md), rule 2; [0028. Discovery and the realm catalog](0028-discovery-and-realm-catalog.md), rules 1, 2, 3, 6 and 8
- [0050. IDs for kernel objects](0050-ids-for-kernel-objects.md), rules 2, 6 and 7; [0053. Eventcounts](0053-eventcounts.md); [0064. The call header](0064-the-call-header-and-wire-encoding.md), rule 8; [0066. Capability parameters and server streams](0066-capability-parameters-and-server-streams.md), rules 6 to 8; [0067. The ASPIS IDL](0067-the-aspis-idl.md), rule 3; [0070. The object ID format](0070-the-object-id-format.md), rule 5
- [0072. The bind interface and bootstrap binding](0072-the-bind-interface-and-bootstrap-binding.md), rules 1 and 4; [0078. The realm namespace and path resolution](0078-the-realm-namespace-and-path-resolution.md), rules 5, 6 and 11
- [Call-language specification: server streams](../design/call-language.md#server-streams-in-the-idl), [L18](../design/call-language.md#l18-stream-history-and-replicas) and [L19](../design/call-language.md#l19-base-discovery-and-enumeration-interfaces)
- [Design backlog, M3](../design/design-backlog.md#m3-node-user-space-and-the-entropy-gate): D53 and D54
- [Design note: applications that extend the system, and the catalog that finds them](../design/extensibility-and-discovery.md)
- [Kubernetes API concepts](https://kubernetes.io/docs/reference/using-api/api-concepts/): efficient detection of changes, watch bookmarks and streaming lists (read 2026-12-14)
- [Apache CouchDB 3.5.4, `/{db}/_changes`](https://docs.couchdb.org/en/stable/api/database/changes.html)
- [Fuchsia, `fuchsia.io`](https://fuchsia.dev/reference/fidl/fuchsia.io): `Directory.Watch`
- [DCE 1.1: Remote Procedure Call (The Open Group, C706)](https://pubs.opengroup.org/onlinepubs/9629399/)
- [RFC 8693, OAuth 2.0 Token Exchange](https://www.rfc-editor.org/info/rfc8693)
