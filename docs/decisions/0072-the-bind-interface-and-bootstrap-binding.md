<!-- SPDX-FileCopyrightText: 2026 Nicole Roy -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# 0072. The bind interface and bootstrap binding

- **Status:** Accepted
- **Date:** 2026-12-14, updated 2026-12-20

## Context

A bind is how a client gets a session from an object's manager ([0002](0002-capability-security-model.md), rule 3; [0014](0014-versioned-object-apis.md), rule 4). Accepted records already fix most of what a bind returns:

- A bind names an interface reference with a major and a minimum minor ([0063](0063-names-and-the-canonical-call-text.md), rule 5).
- A bind to a major that isn't served, or with a minimum minor above what is served, gets `version_unsupported`, which lists what is served ([0065](0065-typed-errors-and-minor-versions-on-the-wire.md), rule 12). A denied bind answers `no_such_object` or `bind_refused`, decided in the same batch (rule 7).
- A bind returns the session's first badge ([0066](0066-capability-parameters-and-server-streams.md), rule 5). Over RPC (remote procedure call) the remote network server mints the session ID ([0064](0064-the-call-header-and-wire-encoding.md), rule 12).
- A body too big for one IPC (inter-process communication) message spills into a memory object, and network servers send it inline, up to 16 MiB ([0064](0064-the-call-header-and-wire-encoding.md), rules 11, 13 and 14).
- A manager refuses a call to a `[local]` method, or a bind to a `[local]` interface, that came through a network server, with `local_only` ([0066](0066-capability-parameters-and-server-streams.md), rule 4). Whether a session is remote is bind state.

What stays open is in the [design backlog](../design/design-backlog.md#m3-node-user-space-and-the-entropy-gate) and the call-language specification:

- **D39 and [L05](../design/call-language.md#l05-the-bind-message):** what the bind message carries and where it is sent, whether it lists the methods it needs, the bind interface's number, the interface of RPC session 0, and how a forwarded bind tells the manager that the session is remote (with [D66](../design/design-backlog.md#m4-a-founding-node-with-an-identity)).
- **D41:** how servers below the bootstrap line bind to each other before any PDP (policy decision point) runs. The build plan puts C18 to C30 below that line. Binds with tokens start with C39, in M5.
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
- **How a forwarded bind is known to be remote.** A `forwarded` field honored only for the network server's credential would work only after C39, and a field is input a client can forge. Leaving all of it to C29 could let the bind message fixed now rule out the safe answer. So the principle is fixed now, and the mechanism waits for C29.

Claude drafted this record from the options set out for the project owner, who accepted every recommendation on 2026-12-14.

## Decision

1. **A bind is a call of `aspis.bind/1`.**
   - `aspis.bind` is an IDL interface under the reserved authority, at the held number `0x0003` ([0070](0070-the-object-id-format.md), rule 5), with one method, `bind`. C18 publishes `interfaces/aspis/bind/v1.idl`. So the bind gets generated grammars, vectors and the compatibility check like any interface, and its request, a trust-boundary parser, is fuzzed ([0068](0068-the-fuzzing-and-differential-testing-gate.md), rule 4).
   - A client calls it on a **bind capability**: a badged capability to the manager's endpoint, whose badge the manager records as one that may bind, never as a session.
   - The request carries:
     - the object's ID, which may be left out when the bind capability names one object, and must match it when given;
     - the interface's ID, its major and the minimum minor ([0014](0014-versioned-object-apis.md), rule 4; [0063](0063-names-and-the-canonical-call-text.md), rule 5);
     - the action groups it asks for (rule 3);
     - optional credentials, an open union: a bootstrap bind leaves them out (rule 4), and C39 adds the token and its proof of possession ([0015](0015-jwt-tokens-and-oidc-identity.md), rules 2 and 3; [0022](0022-spiffe-and-wimse-workload-identity.md), rule 4);
     - a label, which names the client in logs and never carries authority.
   - The request has no field that says a bind is remote or forwarded (rule 6).
   - The reply gives the session's first badge ([0066](0066-capability-parameters-and-server-streams.md), rule 5) and the minor the manager will speak ([0014](0014-versioned-object-apis.md), rule 4). A bind that fails answers with the system errors that already exist, such as `version_unsupported`, `no_such_object`, `bind_refused`, `tree_too_stale` and `local_only` ([0065](0065-typed-errors-and-minor-versions-on-the-wire.md), rules 7 and 12; [0066](0066-capability-parameters-and-server-streams.md), rule 4).
2. **A manager never hands out its unbadged endpoint capability.**
   - Every capability a manager gives out, its bind capabilities and its grant minter (rule 5) included, is a badged copy.
   - Every authority decision a server makes from a badge depends on this rule: bind grants, the two memory badges ([0074](0074-the-memory-server.md), rule 5) and the kinds of entropy sources ([0076](0076-the-entropy-service.md), rule 3).
3. **A bind asks for action groups.**
   - It lists the action groups it needs, from those the interface declares, or asks for "all".
   - The manager expands them to the methods they cover at the session's minor, and evaluates those methods in one batch of OpenID's AuthZEN Authorization API (application programming interface), with `deny_on_first_deny` ([0019](0019-authzen-decision-protocol.md), rule 1). So a bind gets all it asked for or nothing. The `discover` check of [0065](0065-typed-errors-and-minor-versions-on-the-wire.md), rule 7 rides in the same batch.
   - The manager records the granted methods beside the session's minor. A call to a method outside them is refused with `method_not_granted`.
   - Whether a group that gains a method in a later minor widens existing grants stays [L11](../design/call-language.md#l11-groups-that-grow-in-a-minor)'s.
4. **Below the bootstrap line, a bind grant is the authority.**
   - The root server gives each client it starts one **bind grant** for each manager the client's boot manifest entry allows ([0073](0073-the-root-server-and-the-boot-manifest.md), rule 2). A grant is a bind capability that the manager minted for that client.
   - The client makes the ordinary bind of rule 1, with no credentials. The manager authorizes it by the grant's badge, never by a field in the message. A bind outside what the grant allows is refused as a policy denial is ([0065](0065-typed-errors-and-minor-versions-on-the-wire.md), rule 7).
   - Grants last for the node's life. Servers below the line keep them after the first PDP starts, since the PDP and the servers it depends on can't depend on it to bind to each other.
   - C39 adds credentials to the same bind. From M3 on, one bind message, one parser and one version negotiation serve every client.
   - The entropy service is reached the same way, by its consumers and its sources alike ([0076](0076-the-entropy-service.md), rule 5).
   - Two capabilities reach another server without a bind:
     - the kernel's copy of a job's memory endpoint, on which the kernel sends memory requests: a kernel protocol fixed by [0058](0058-jobs-and-budgets.md), rule 6, not a session;
     - the runtime's `aspis.memory/1` badge in the startup block, which every process needs before it can allocate, so the spawner gives it already badged ([0074](0074-the-memory-server.md), rule 5).
   - Every other capability that reaches a server without a bind is a route that the boot manifest names and the root server hands out, or one that such a route returns. Examples are the manager session and the grant minter (rule 5), the root server's own interfaces ([0073](0073-the-root-server-and-the-boot-manifest.md), rule 6), `aspis.memory.manage/1` and the pager registration capabilities ([0074](0074-the-memory-server.md), rules 6 and 7), `aspis.sequence/1` ([0077](0077-the-object-store-and-the-storage-servers.md), rule 4) and the root server's `aspis.lifecycle/1` sessions ([0081](0081-shutdown-reboot-and-power.md), rule 4). So reviewing the manifest covers them too.
5. **Every spawned process holds a session to its manager, `aspis.manager/1`.**
   - Root slot 6 of a spawned process holds a session of `aspis.manager/1`, a `[local]` interface at the held number `0x0206` ([0070](0070-the-object-id-format.md), rule 5). The startup block's SELF record names it.
   - Whoever manages the process serves it: the root server in M3, and the process manager from C49 ([0060](0060-processes-native-spawn-and-elf.md), rules 1 and 2).
   - It has three methods:
     - `ready()`, which an ordered start waits for ([0073](0073-the-root-server-and-the-boot-manifest.md), rule 3);
     - `announce(grant_minter)`, by which a manager hands its spawner the badged capability that mints its bind grants;
     - `report(status)`, by which a process reports its state.
   - The spawner makes this session as it spawns the process, so it takes no bind. The root server has no manager, and no manager session.
   - The root server's own control methods are in other interfaces ([0073](0073-the-root-server-and-the-boot-manifest.md), rule 6).
6. **Remoteness comes from the capability a bind arrives on.**
   - Like bootstrap authority, it is never read from a field a client writes. A client that could say it was local would reach `[local]` methods, and defeat [0066](0066-capability-parameters-and-server-streams.md), rule 4.
   - `0x0004` is held for the interface of RPC session 0, the peer network server's own interface ([0070](0070-the-object-id-format.md), rule 5; [The RPC request](../design/call-language.md#the-rpc-request)). C29 defines its methods, and how a network server gets the bind capabilities that mark the sessions bound through them as remote (with D66).

The sequence below shows rules 4 and 5 together in M3, for one manager and one client. The order of `announce` and `ready` within a manager's start is C19's.

```mermaid
sequenceDiagram
    participant R as Root server
    participant M as Manager
    participant C as Client
    R->>M: spawn, with its aspis.manager/1 session in slot 6
    M->>R: announce(grant_minter)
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
  - the token-carrying form of a bind, the credentials union's arms and their size (C39, the rest of D39 and L05);
  - the methods of RPC session 0, and how forwarder bind capabilities reach the network server (C29, with D66).
- **One bind path from M3 to M9.** Early servers negotiate versions, get `version_unsupported` and grow by minors exactly as later clients do. C39 adds credentials, not a second path.
- **Each manager keeps a new kind of badge.** Every manager has a grant-minting step and a table of grant badges beside its sessions. The manager library ([0079](0079-base-discovery-and-enumeration.md), rule 7) dispatches binds through its bootstrap authorizer, which checks the grant, until C39's policy enforcement point takes over.
- **The manifest is the whole of early authority.** No policy revokes a bootstrap grant, so reviewing the boot manifest's grant table is how early authority is reviewed. C19 defines that table, and what a grant can name: the interface and major, the action groups and the object.
- **Name lookups return IDs only until C39.** The name service holds no other manager's bind capability, so before a PDP clients bind with the grants their manifest entries gave them ([0078](0078-the-realm-namespace-and-path-resolution.md), rule 5).
- **A restarted manager has lost its sessions and its grants.** Old session badges answer `session_ended`, and clients bind again on their grants. The root server re-issues the manager's grants to the new instance from the manifest ([0082](0082-supervision-of-system-servers.md), rule 4). Clients keep the grant capabilities they hold, since the manager's endpoint outlives the instance ([0082](0082-supervision-of-system-servers.md), rule 3). How the root server hands the grant table to the new instance is C73's.
- **Root slot 6 and SELF's field are named.** The kernel specification's startup block names `aspis.manager/1` in both. The kernel changes nothing: the session is a capability like any other.
- **Left to C18:** `aspis.bind/1`'s and `aspis.manager/1`'s IDL, with their bounds, such as the label's length and `report`'s status; the interface the grant minter speaks; how a client learns which minor of `aspis.bind/1` a bind capability serves; and how a client asks for a method that is in no action group.
- **The process manager takes over `aspis.manager/1`** for the processes it starts (C49).

## References

- [0002](0002-capability-security-model.md), [0014](0014-versioned-object-apis.md), [0015](0015-jwt-tokens-and-oidc-identity.md), [0018](0018-cedar-policy-language.md), [0019](0019-authzen-decision-protocol.md), [0022](0022-spiffe-and-wimse-workload-identity.md), [0027](0027-applications-extend-the-system.md), [0049](0049-capability-spaces-rights-and-revocation.md), [0058](0058-jobs-and-budgets.md), [0060](0060-processes-native-spawn-and-elf.md), [0063](0063-names-and-the-canonical-call-text.md), [0064](0064-the-call-header-and-wire-encoding.md), [0065](0065-typed-errors-and-minor-versions-on-the-wire.md), [0066](0066-capability-parameters-and-server-streams.md), [0068](0068-the-fuzzing-and-differential-testing-gate.md), [0070](0070-the-object-id-format.md)
- [0073](0073-the-root-server-and-the-boot-manifest.md), [0074](0074-the-memory-server.md), [0076](0076-the-entropy-service.md), [0078](0078-the-realm-namespace-and-path-resolution.md), [0079](0079-base-discovery-and-enumeration.md) and [0082](0082-supervision-of-system-servers.md)
- [The call-language specification](../design/call-language.md): [Sessions, badges and proxies](../design/call-language.md#sessions-badges-and-proxies), [Local methods and interfaces](../design/call-language.md#local-methods-and-interfaces), [A denied bind](../design/call-language.md#a-denied-bind), [L05](../design/call-language.md#l05-the-bind-message), [L11](../design/call-language.md#l11-groups-that-grow-in-a-minor)
- [The kernel specification: the startup block](../design/kernel-specification.md#the-startup-block)
- [The policy note, §5.1](../design/policy-and-decisions.md#51-binding-to-an-object)
- [The build plan](../design/build-plan.md) ("Bootstrap authority")
- [Design backlog](../design/design-backlog.md#m3-node-user-space-and-the-entropy-gate): D39, D41; [D66](../design/design-backlog.md#m4-a-founding-node-with-an-identity)
- [AuthZEN Authorization API 1.0](https://openid.net/specs/authorization-api-1_0.html), OpenID Final Specification, 11 January 2026: §7 (Access Evaluations API) and §7.1.2.1 (evaluation semantics)
- [Genode Foundations 26.05, "Recursive system structure"](https://genode.org/documentation/genode-foundations/26.05/architecture/Recursive_system_structure.html)
- [Fuchsia, protocol capabilities](https://fuchsia.dev/fuchsia-src/concepts/components/v2/capabilities/protocol)
- [The seL4 Microkit manual](https://docs.sel4.systems/projects/microkit/manual/latest/), version 2.4.0
