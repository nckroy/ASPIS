<!-- SPDX-FileCopyrightText: 2026-2027 Nicole Roy -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# 0072. The bind interface and bootstrap binding

- **Status:** Accepted
- **Date:** 2026-12-14, updated 2027-01-01

## Context

A bind is how a client gets a session from an object's manager ([0002](0002-capability-security-model.md), rule 3; [0014](0014-versioned-object-apis.md), rule 4). Accepted records already fix most of what a bind returns:

- A bind names an interface reference with a major and a minimum minor ([0063](0063-names-and-the-canonical-call-text.md), rule 5).
- A bind to a major that isn't served, or with a minimum minor above what is served, gets `version_unsupported`, which lists what is served ([0065](0065-typed-errors-and-minor-versions-on-the-wire.md), rule 12). A denied bind answers `no_such_object` or `bind_refused`, decided in the same batch (rule 7).
- A bind returns the session's first badge ([0066](0066-capability-parameters-and-server-streams.md), rule 5). Over RPC (remote procedure call) the remote network server mints the session ID ([0064](0064-the-call-header-and-wire-encoding.md), rule 12).
- A body too big for one IPC (inter-process communication) message spills into a memory object, and network servers send it inline, up to 16 MiB ([0064](0064-the-call-header-and-wire-encoding.md), rules 11, 13 and 14).
- A manager refuses a call to a `[local]` method, or a bind to a `[local]` interface, that came through a network server, with `local_only` ([0066](0066-capability-parameters-and-server-streams.md), rule 4). Whether a session is remote is bind state.

What stays open is in the [design backlog](../design/design-backlog.md#m3-node-user-space-and-the-entropy-gate) and the call-language specification:

- **D39 and [L05](../design/call-language.md#l05-the-bind-message):** what the bind message carries and where it is sent, whether it lists the methods it needs, the bind interface's number, the interface of RPC session 0, and how a forwarded bind tells the manager that the session is remote (with [D66](../design/design-backlog.md#m4-a-founding-node-with-an-identity)).
- **D41:** how servers below the bootstrap line bind to each other before any PDP (policy decision point) runs. The build plan puts C18 to C30a below that line. Binds with tokens start with C39a, in M6.
- **The manager session.** The [kernel specification's startup block](../design/kernel-specification.md#the-startup-block) keeps a spawned process's root slot 6 "for the manager session (C18)", and its SELF record has a field for that session, "0 until C18". No record says what the session speaks.

Accepted records constrain the answers:

- **A badge proves nothing if its holder could have made it.** An endpoint badge is set once, by a holder of an unbadged endpoint capability making a badged copy ([0049](0049-capability-spaces-rights-and-revocation.md), rule 3). So any holder of a manager's unbadged endpoint capability can mint any badge, and act as any session.
- **Before the first PDP, authority comes only from the capabilities the root server hands out** ([0018](0018-cedar-policy-language.md), rule 5). No tokens exist below the bootstrap line.
- **Two accepted records said otherwise.** [0027](0027-applications-extend-the-system.md), rule 2 had every client bind "with a token and proof of possession", and [0015](0015-jwt-tokens-and-oidc-identity.md), rule 1 had a client present a JWT (JSON Web Token) whenever it binds. Neither can hold below the bootstrap line. This record goes with in-place edits of both, which make the bind grant of rule 4 the authority there. [0015](0015-jwt-tokens-and-oidc-identity.md), rules 2 and 3 then describe the binds that carry a token, and [0022](0022-spiffe-and-wimse-workload-identity.md), rule 4 says only what form a proof takes when one is given, so neither changes.
- **A bind that needs several methods is checked in one batch** ([0019](0019-authzen-decision-protocol.md), rule 1). The [policy note](../design/policy-and-decisions.md#51-binding-to-an-object) has the manager evaluate "every method the bind asks for", and the system error `method_not_granted` already exists for a method outside what a bind authorized. Policy is written in action groups, which the IDL (interface definition language) declares ([0018](0018-cedar-policy-language.md), rule 4; [0063](0063-names-and-the-canonical-call-text.md), rule 7).
- **The numbers `0x0003` to `0x00ff` are kept for protocol interfaces** ([0070](0070-the-object-id-format.md), rule 5).

The options, and why these were chosen:

- **Where a bind is sent.** An IDL interface keeps the bind in the checked and fuzzed world of generated grammars. A protocol method in the call header, `0xFF09`, would put a large and growing credentials body outside the IDL, with no generated grammar or compatibility check, and would need an edit of [0064](0064-the-call-header-and-wire-encoding.md), rule 8. A method of the base discovery interface `aspis.base` would make binding the object's act rather than its manager's, and discovery would need a session first.
- **What a bind asks for.** Action groups ask in the terms policy is written in. Method numbers would make clients depend on numbers rather than on the policy's words, for a batch of the same size. A bind that implies every method over-grants, and makes every bind evaluate every method.
- **Binding before a PDP.** Four paths were weighed, three of them other systems':
  - The seL4 Microkit has no binding at run time. Channels are declared in the system description and set up before anything runs. Below the line, that would give ASPIS two kinds of client, and early servers no version negotiation.
  - Genode routes every session request through the client's parent, which may deny it, serve it, route it to a child that announced the service, or forward it to its own parent, rewriting arguments such as the label. Here that would put the root server on every early bind's path, as a second forwarding path beside the network server's.
  - The root server could bind on each client's behalf and hand out the session. The client would lose the bind reply, so it couldn't learn the minor, since the startup block's CAPS record carries no interface or minor.
  - Fuchsia's component framework has a parent offer a protocol that a child uses, and routing is the authority. Bind grants follow it: the route is a capability, and the bind behind it is the ordinary one.
- **The manager session.** Leaving slot 6 empty until the process manager (C49) would leave the root server with no way to learn that a server is ready, or to collect each manager's means of minting grants, except ad hoc capabilities. Making it the bind route is Genode's path, above.
- **How a process gets a scheduling context configured.** Only a holder of scheduling control configures one ([0051](0051-scheduling-timers-and-deadlines.md), rule 1), and a passive server whose caller has left needs one to finish on ([0051](0051-scheduling-timers-and-deadlines.md), rule 3). The manager could do it on request, through a fourth method of the manager session (chosen). The root server could set up one spare from the boot manifest, but then the number is fixed. Or each passive server could get a copy of scheduling control for its core, but then more programs hold an authority that only managers hold today.
- **How a forwarded bind is known to be remote.** A `forwarded` field honored only for the network server's credential would work only after C39, and a field is input a client can forge. Leaving all of it to C29 could let the bind message fixed now rule out the safe answer. So the principle is fixed now, and the mechanism waits for C29.

Claude drafted this record from the options set out for the project owner, who accepted every recommendation on 2026-12-14. The project owner chose rule 5's fourth method on 2026-12-20. On 2026-12-21, while C18 was built, the project owner decided which minor a capability speaks that no bind made, and accepted that a manager that presents no object by ID serves one object, itself (both in rule 1).

## Decision

1. **A bind is a call of `aspis.bind/1`.**
   - `aspis.bind` is an IDL interface under the reserved authority, at `0x0003` ([0070](0070-the-object-id-format.md), rule 5), with one method at 1.0, `bind`. Minor 1.1 adds two, `word` and `renew` (rule 4). Its file is `interfaces/aspis/bind/v1.idl`, whose 1.0 C18 published. 1.1 is C39a's, and is published once the login has used it. So the bind gets generated grammars, vectors and the compatibility check like any interface, and its request, a trust-boundary parser, is fuzzed ([0068](0068-the-fuzzing-and-differential-testing-gate.md), rule 4).
   - A client calls it on a **bind capability**: a badged capability to the manager's endpoint, whose badge the manager records as one that may bind, never as a session.
   - The request carries:
     - the object's ID, which may be left out when the bind capability names one object, and must match it when given. A manager that presents no object by ID, as the drivers and each volume's storage server don't ([0070](0070-the-object-id-format.md), rule 5), serves one object, itself, and a bind names it by leaving the field out;
     - the interface's ID, its major and the minimum minor ([0014](0014-versioned-object-apis.md), rule 4; [0063](0063-names-and-the-canonical-call-text.md), rule 5);
     - the action groups it asks for, at most 8 (rule 3);
     - optional credentials, an open union. A bootstrap bind leaves them out (rule 4). At 1.0 the union has no arm. Minor 1.1 adds the first, `tokens`: an access token, which is left out where a program acts for itself, the program's WIT and a proof, as [0099](0099-the-token-profile-and-login.md) has them. A manager refuses an arm that it doesn't know or that its minor doesn't have, and never ignores one. The answer is `token_rejected`, or `value_too_new` for an arm that only a newer minor has. A 1.0 request never spills, so the bind capability of a manager that serves only 1.0 has no grant right, and credentials that make the request spill get `malformed` before the manager sees the arm (below). In each case nothing ran;
     - a label of at most 64 octets, which names the client in logs and never carries authority.
   - With these bounds, a bind without credentials always fits one message and never spills ([0064](0064-the-call-header-and-wire-encoding.md), rule 11).
   - The request has no field that says a bind is remote or forwarded (rule 6).
   - The reply gives the session's first badge ([0066](0066-capability-parameters-and-server-streams.md), rule 5) and the minor the manager will speak ([0014](0014-versioned-object-apis.md), rule 4). From 1.1 on, a bind with tokens is also told the session's number, and when the session ends if nobody renews it, as a value of the node's count. A bind that fails answers with the system errors that already exist, such as `version_unsupported`, `no_such_object`, `bind_refused`, `tree_too_stale` and `local_only` ([0065](0065-typed-errors-and-minor-versions-on-the-wire.md), rules 7 and 12; [0066](0066-capability-parameters-and-server-streams.md), rule 4).
   - **Every capability that no bind made speaks the highest minor its server serves**, of the interface it speaks.
     - These are: a bind capability, which speaks `aspis.bind/1`; the manager session and the grant minter (rule 5); the runtime's `aspis.memory/1` badge, and every other route of rule 4; and a session that a method returns or takes.
     - The server records that minor when it makes the session. Nothing tells the client which it is.
     - A request with a field the server doesn't know at that minor is refused with `field_too_new`, and nothing runs ([0065](0065-typed-errors-and-minor-versions-on-the-wire.md), rule 12). So the client can call again, or bind again, without the field.
     - The exception is a newer field, or a newer method, that makes the request spill, when no request of the server's minor needs the grant right. The capability then lacks that right, so the body's memory object doesn't travel with the request ([0054](0054-ipc-endpoints.md), rule 7). The server can't read the body and answers `malformed`: nothing runs, but the client isn't told what was too new. Tokens are the first case, and there the client finds out before it sends any: it asks for the manager's `word` first (rule 4), a short request that a 1.0 server refuses as a method that it doesn't have. For other cases it stays open whether a client should do better.
     - **For `aspis.bind/1` the highest minor depends on the manager:** one that takes tokens serves 1.1, and any other 1.0. A bind capability of the first has the grant right, since a request with tokens spills, and that manager needs a buffer for long requests. A passive server takes no long request, so it can't take tokens.
     - They are the exception to [0065](0065-typed-errors-and-minor-versions-on-the-wire.md), rule 11: no bind fixed their minor, so a client may send a field newer than its server's.
     - The kernel's copy of a job's memory endpoint (rule 4) isn't one of them. It carries a kernel protocol, not a session, and the kernel's requests are read tolerantly.
2. **A manager never hands out its unbadged endpoint capability.**
   - Every capability a manager gives out, its bind capabilities and its grant minter (rule 5) included, is a badged copy.
   - Every authority decision a server makes from a badge depends on this rule: bind grants, the two memory badges ([0074](0074-the-memory-server.md), rule 5) and the kinds of entropy sources ([0076](0076-the-entropy-service.md), rule 3).
3. **A bind asks for action groups.**
   - It lists the action groups it needs, from those the interface declares, or asks for "all" by leaving the list out. A method in no group is reached only through "all".
   - The manager expands them to the methods they cover at the session's minor, and evaluates those methods in one batch of OpenID's AuthZEN Authorization API (application programming interface), with `deny_on_first_deny` ([0019](0019-authzen-decision-protocol.md), rule 1). So a bind gets all it asked for or nothing. The `discover` check of [0065](0065-typed-errors-and-minor-versions-on-the-wire.md), rule 7 rides in the same batch.
   - One batch holds 64 questions ([0085](0085-cedar-schemas-and-the-authzen-profile.md), rule 6). A bind that has more, `discover` included, is asked in several batches, `discover` in the first. The manager sends every batch, whatever the first ones answer, so that timing tells no more than with one ([0065](0065-typed-errors-and-minor-versions-on-the-wire.md), rule 7). A denial in any of them, or an answer the manager refuses, refuses the whole bind, and the session depends on what every batch relied on.
   - A bind for a group the interface doesn't declare, or for groups that hold no method at the session's minor, is refused as a policy denial is. A session with no methods is of no use.
   - The manager records the granted methods beside the session's minor. A call to a method outside them is refused with `method_not_granted`.
   - Whether a group that gains a method in a later minor widens existing grants stays [L11](../design/call-language.md#l11-groups-that-grow-in-a-minor)'s.
4. **Below the bootstrap line, a bind grant is the authority.**
   - The root server gives each client it starts one **bind grant** for each manager the client's boot manifest entry allows ([0073](0073-the-root-server-and-the-boot-manifest.md), rule 2). A grant is a bind capability that the manager minted for that client.
   - The client makes the ordinary bind of rule 1, with no credentials. The manager authorizes it by the grant's badge, never by a field in the message. A bind outside what the grant allows is refused as a policy denial is ([0065](0065-typed-errors-and-minor-versions-on-the-wire.md), rule 7): with `bind_refused` when the grant names the object, since its holder then knows of it, and otherwise with `no_such_object`.
   - **A manager may also mint grants itself, for clients that it knows** (C49a; `Core::mint_own` in `crates/call`). dm does so for its four places for programs ([0113](0113-the-process-manager-and-a-logins-programs.md), rule 8, proposed). Such a grant names no object, has no role, and is for this node. The manager mints it when it starts, with a number that the root server never takes, keeps it, and hands out copies. It ends what was bound with it by itself, as `end_sessions` does (rule 5), and keeps the grant for the next client. So for these the manager's own code says what they allow, and not the manifest.
   - Grants last for the node's life. Servers below the line keep them after the first PDP starts, since the PDP and the servers it depends on can't depend on it to bind to each other.
   - **Above the line the same bind carries credentials** (C39a; [0099](0099-the-token-profile-and-login.md), rules 24 and 25). From M3 on, one bind message, one parser and one version negotiation serve every client.
     - The grant still bounds what can be bound. Tokens never widen it: the bind has to be allowed by the grant and by the realm's policies.
     - A manager that takes tokens refuses a bind without them, with `bind_refused`. The exception is a grant whose role is on a list of the manager's own, for its clients below the line. The list is empty unless the manager fills it.
     - **The login is above the line and takes no tokens.** `aspis.login/1` is bound on the grant alone, since nobody has a token before it ([0015](0015-jwt-tokens-and-oidc-identity.md), rule 1).
     - `word()` gives the manager's word: 16 octets that it draws at each start, and that every proof is made for. It needs no credentials, and tells nothing else.
     - `renew(number, credentials)` shows new tokens for an open session, on the bind capability that it was bound with, and gives its new end. A refusal leaves the session as it was. A number that isn't a session of that capability gets `session_ended`. If the tokens are another person's or another program's, the answer is `bind_refused`.
     - Binds from another node are at 1.0 and carry no tokens yet. How they will is open (D89, D92).
   - The entropy service is reached the same way, by its consumers and its sources alike ([0076](0076-the-entropy-service.md), rule 5).
   - Two capabilities reach another server without a bind:
     - the kernel's copy of a job's memory endpoint, on which the kernel sends memory requests: a kernel protocol fixed by [0058](0058-jobs-and-budgets.md), rule 6, not a session;
     - the runtime's `aspis.memory/1` badge in the startup block, which every process needs before it can allocate, so the spawner gives it already badged ([0074](0074-the-memory-server.md), rule 5).
   - Every other capability that reaches a server without a bind is a route that the boot manifest names and the root server hands out, or one that a method of such a route or of `aspis.memory/1` returns or takes. Examples are the manager session and the grant minter (rule 5), the root server's own interfaces ([0073](0073-the-root-server-and-the-boot-manifest.md), rule 6), `aspis.memory.manage/1`, the pager registration capabilities and the pagers' `aspis.memory.reclaim/1` sessions ([0074](0074-the-memory-server.md), rules 6 and 7), `aspis.sequence/1` ([0077](0077-the-object-store-and-the-storage-servers.md), rule 4) and the root server's `aspis.lifecycle/1` sessions ([0081](0081-shutdown-reboot-and-power.md), rule 4). So reviewing the manifest covers them too.
5. **Every spawned process holds a session to its manager, `aspis.manager/1`.**
   - Root slot 6 of a spawned process holds a session of `aspis.manager/1`, a `[local]` interface at `0x0206` ([0070](0070-the-object-id-format.md), rule 5). The startup block's SELF record names it.
   - Whoever manages the process serves it: the root server for the manifest's entries, and the process manager for the programs that it starts ([0060](0060-processes-native-spawn-and-elf.md), rules 1 and 2; C49a, in test images so far).
   - **The process manager takes a program's grant minter and drops it,** and reads no report: nobody gets a grant of a program's so far ([0113](0113-the-process-manager-and-a-logins-programs.md), Consequences, proposed).
   - It has four methods at 1.0:
     - `ready()`, which an ordered start waits for ([0073](0073-the-root-server-and-the-boot-manifest.md), rule 3);
     - `announce(grant_minter)`, by which a manager hands its spawner the badged capability that mints its bind grants;
     - `report(status, detail, waiting_for)`, by which a process reports its state: running, degraded, failed or waiting, with a number of its own for the log, and, when it waits, what for;
     - `configure(context, core, budget, period, extra_refills, badge)`, by which a process has its manager configure a scheduling context it made. The arguments are those of `aspis.kernel.sched_control`'s `configure`, with the core, which counts the cores online from 0. The kernel refuses what would take the context's job past its share of that core, whoever asks ([0058](0058-jobs-and-budgets.md), rule 8).
   - **Minor 1.1 adds a fifth, `offer(number, interface, major, session)`.** By it a server hands its spawner a session of an interface that it serves, for a client that reaches it without a bind (rule 4), such as `aspis.memory.manage/1`. The number, the interface and the major must be what a route of the manifest expects, or what the manager itself needs: the root server calls `aspis.memory.manage/1` on the session that the memory server offers, and no route names that one ([0073](0073-the-root-server-and-the-boot-manifest.md), rule 5). The root server keeps the session and gives each run of a client a duplicate, so a client can restart ([0066](0066-capability-parameters-and-server-streams.md), rule 5). C83 published 1.1, as its first user.
   - **`announce` and each `offer` come before `ready`.** A `ready` that comes before what the manifest expects of the process is refused with `method_not_granted`, as a second `announce` or `offer` is. So once an entry is ready, its clients can have their grants at once.
   - **The grant minter speaks `aspis.bind.grants/1`**, a `[local]` interface at `0x0214` ([0070](0070-the-object-id-format.md), rule 5), which every manager serves. It has three methods:
     - `mint(number, object, role, label, remote)` makes a grant for one client, which allows nothing yet. A grant may name one object. It may carry a role, a number whose meaning is the manager's, from which the entropy service reads a source's kind ([0076](0076-the-entropy-service.md), rule 3). A label carries no authority (rule 1), and a role does. `remote` says that the client is a network server, whose sessions may be used from another node (rule 6). A manager's runtime takes such a grant only if the manager says that it serves other nodes. Any other refuses it with `remote_unsupported` (C29).
A grant whose `mint` nobody got the answer to ends once no retry can ask for it, and its number is free again, unless `allow` has given it an interface by then (C18).
     - `allow(number, allowed)` lets a grant bind one more interface, with its major and its action groups, or all of them. A grant allows up to four, so one grant covers all that its client uses of the manager. Its caller allows each before it hands the grant to the client.
     - `end_sessions(number)` ends every session bound through a grant, and keeps the grant.
     - The caller picks a grant's number, and the grant's badge follows from the number alone. So a grant minted again with its number, and allowed the same interfaces, after the manager restarts, makes the capability its client holds work again ([0082](0082-supervision-of-system-servers.md), rule 4). A number in use is refused, so two clients never share a grant.
     - No request of the minter spills, as no bind does, so a manager that takes no spilled body, such as a passive one, serves both. That is why a grant's interfaces come one call each.
   - The spawner makes this session as it spawns the process, so it takes no bind. The root server has no manager, and no manager session.
   - The root server's own control methods are in other interfaces ([0073](0073-the-root-server-and-the-boot-manifest.md), rule 6).
6. **Remoteness comes from the capability a bind arrives on.**
   - Like bootstrap authority, it is never read from a field a client writes. A client that could say it was local would reach `[local]` methods, and defeat [0066](0066-capability-parameters-and-server-streams.md), rule 4.
   - **The mark is the grant's.** Each network server holds a grant minted with `remote` (rule 5), one for each peer at each manager that peers may reach. So a manager's limits for each grant are limits for each peer. The bind itself counts as remote too, so its answer is kept for its full time. A bind on such a grant to an interface that is `[local]` or `[kernel]` is refused with `local_only` (C29).
  - `0x0004` is `aspis.rpc.node/1`, the interface of RPC session 0, the peer network server's own ([0070](0070-the-object-id-format.md), rule 5; [The RPC request](../design/call-language.md#the-rpc-request)). It has one method, `bind`, with the fields of rule 1, octet for octet. The network server there passes it on, on the peer's grant at the manager that serves the interface, and answers `no_such_object` when there is none (C29).
  - **A client gets a bind capability for another node from its own network server,** through `aspis.rpc.peers/1` (`0x022c`), which is `[local]`. The bind that it makes there is the one that it makes on its own node (C29).
  - **A session that wasn't bound for another node may still go to one,** as a parameter or in an answer ([0066](0066-capability-parameters-and-server-streams.md), rule 4). Its badge then becomes remote by `session_exported`, which only takes from what it can do. The manager believes the node's name that the message gives only on a session bound through a `remote` grant (C29).

The sequence below shows rules 4 and 5 together in M3, for one manager and one client.

```mermaid
sequenceDiagram
    participant R as Root server
    participant M as Manager
    participant C as Client
    R->>M: spawn, with its aspis.manager/1 session in slot 6
    M->>R: announce(grant_minter)
    opt A route expects a session
        M->>R: offer(number, interface, major, session)
    end
    M->>R: ready()
    R->>M: mint a grant for C, as the manifest allows
    M-->>R: a badged bind capability, the grant
    R->>C: spawn, with the grant among its named capabilities
    C->>M: aspis.bind/1 bind(interface, major, minimum minor, groups), on the grant
    M->>M: check the groups against what the grant's badge allows
    M-->>C: the session's first badge and the minor spoken
```

## Consequences

- **D41 is settled, and D39 and L05 in part.** D39's message and numbering by rules 1 and 3, D41 by rule 4, and L05's principle of remoteness by rule 6. What stays open:
  - how a bind from another node carries tokens (the rest of D39 and L05; D92). On one node rules 1 and 4 have the form, with its sizes in [0099](0099-the-token-profile-and-login.md), rule 24;
  - how the grants for peers get into the boot manifest ([0073](0073-the-root-server-and-the-boot-manifest.md), rule 2), and which managers have them (C29, with D66).
- **One bind path from M3 to M9.** Early servers negotiate versions, get `version_unsupported` and grow by minors exactly as later clients do. C39a adds credentials, not a second path.
- **Each manager keeps a new kind of badge.** Every manager has a grant-minting step and a table of grant badges beside its sessions. C18's runtime, under the manager library ([0079](0079-base-discovery-and-enumeration.md), rule 7), dispatches binds through its bootstrap authorizer, which checks the grant. In a manager that takes tokens the policy enforcement point does so, `aspis-enforce`, which has the bootstrap authorizer inside. The node manager has it, and a build of the name service that checks people, both in test images alone so far (C39a).
- **The manifest is the whole of early authority,** but for the grants that a manager mints for clients of its own (rule 4). No policy revokes a bootstrap grant, so reviewing the boot manifest's grant table is how early authority is reviewed. C19 defined that table. Its rows are the minter's arguments (rule 5): a grant's number, object, role and label, and the interfaces it allows, each with its major and action groups.
- **Name lookups return IDs only,** until managers can hand a person on to each other, which isn't built. The name service holds no other manager's bind capability, so clients bind with the grants their manifest entries gave them ([0078](0078-the-realm-namespace-and-path-resolution.md), rule 5).
- **A restarted manager has lost its sessions and its grants.** Old session badges answer `session_ended`, and clients bind again on their grants. The root server re-issues the manager's grants to the new instance from the manifest ([0082](0082-supervision-of-system-servers.md), rule 4). Clients keep the grant capabilities they hold, since the manager's endpoint outlives the instance ([0082](0082-supervision-of-system-servers.md), rule 3). The root server mints them again, each with its number, once the new instance is ready (C19).
- **Root slot 6 and SELF's field are named.** The kernel specification's startup block names `aspis.manager/1` in both. The kernel changes nothing: the session is a capability like any other.
- **What C18 wrote:** the three interface files, `interfaces/aspis/bind/v1.idl`, `interfaces/aspis/bind/grants/v1.idl` and `interfaces/aspis/manager/v1.idl`, with their bounds. The first is published at 1.0: a client process has bound through a grant that a server process minted, on the kernel (the in-QEMU test's step R21). C19, whose root server serves the manager session and calls the minter, published the other two at 1.0. C83, whose memory server is the first to call `offer` (rule 5), published the manager's 1.1.
- **What C29 wrote:** `interfaces/aspis/rpc/node/v1.idl` and `interfaces/aspis/rpc/peers/v1.idl`, which are unpublished, and a runtime that takes `remote` grants. No server says yet that it serves other nodes.
- **What C39a wrote:** `aspis.bind/1` 1.1, unpublished, the client's side of it in `crates/session` (`TokenBinder`), `crates/enforce`, and the first two servers that use it: the node manager ([0107](0107-the-node-manager.md)), and the name service's check ([0078](0078-the-realm-namespace-and-path-resolution.md), rule 6).
- **The process manager has taken over `aspis.manager/1`** for the processes that it starts (C49a): all of 1.1, in test images so far.

## References

- [0002](0002-capability-security-model.md), [0014](0014-versioned-object-apis.md), [0015](0015-jwt-tokens-and-oidc-identity.md), [0018](0018-cedar-policy-language.md), [0019](0019-authzen-decision-protocol.md), [0022](0022-spiffe-and-wimse-workload-identity.md), [0027](0027-applications-extend-the-system.md), [0049](0049-capability-spaces-rights-and-revocation.md), [0058](0058-jobs-and-budgets.md), [0060](0060-processes-native-spawn-and-elf.md), [0063](0063-names-and-the-canonical-call-text.md), [0064](0064-the-call-header-and-wire-encoding.md), [0065](0065-typed-errors-and-minor-versions-on-the-wire.md), [0066](0066-capability-parameters-and-server-streams.md), [0068](0068-the-fuzzing-and-differential-testing-gate.md), [0070](0070-the-object-id-format.md)
- [0073](0073-the-root-server-and-the-boot-manifest.md), [0074](0074-the-memory-server.md), [0076](0076-the-entropy-service.md), [0078](0078-the-realm-namespace-and-path-resolution.md), [0079](0079-base-discovery-and-enumeration.md) and [0082](0082-supervision-of-system-servers.md); [0099](0099-the-token-profile-and-login.md)
- [The call-language specification](../design/call-language.md): [Sessions, badges and proxies](../design/call-language.md#sessions-badges-and-proxies), [Local methods and interfaces](../design/call-language.md#local-methods-and-interfaces), [A denied bind](../design/call-language.md#a-denied-bind), [L05](../design/call-language.md#l05-the-bind-message), [L11](../design/call-language.md#l11-groups-that-grow-in-a-minor)
- [The kernel specification: the startup block](../design/kernel-specification.md#the-startup-block)
- [The policy note, §5.1](../design/policy-and-decisions.md#51-binding-to-an-object)
- [The build plan](../design/build-plan.md) ("Bootstrap authority")
- [Design backlog](../design/design-backlog.md#m3-node-user-space-and-the-entropy-gate): D39, D41; [D66](../design/design-backlog.md#m4-a-founding-node-with-an-identity)
- [AuthZEN Authorization API 1.0](https://openid.net/specs/authorization-api-1_0.html), OpenID Final Specification, 11 January 2026: §7 (Access Evaluations API) and §7.1.2.1 (evaluation semantics)
- [Genode Foundations 26.05, "Recursive system structure"](https://genode.org/documentation/genode-foundations/26.05/architecture/Recursive_system_structure.html)
- [Fuchsia, protocol capabilities](https://fuchsia.dev/fuchsia-src/concepts/components/v2/capabilities/protocol)
- [The seL4 Microkit manual](https://docs.sel4.systems/projects/microkit/manual/latest/), version 2.4.0
