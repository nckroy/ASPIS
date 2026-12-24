<!-- SPDX-FileCopyrightText: 2026 Nicole Roy -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# 0092. The node PDP and the policy service

- **Status:** Proposed
- **Date:** 2026-12-23

## Context

Every permission in a realm is a Cedar policy in the authorization tree ([0018](0018-cedar-policy-language.md), rules 1 and 2). Two programs work with these policies:

- **The policy decision point (PDP, C32)** runs on every node. An object's manager asks it whether somebody may do something, in AuthZEN's messages ([0019](0019-authzen-decision-protocol.md), rule 3; [0085](0085-cedar-schemas-and-the-authzen-profile.md), rule 6).
- **The policy service (C33)** checks each change of a policy, a grant or a schema before it is written ([0018](0018-cedar-policy-language.md), rule 7).

Accepted records leave open how the PDP knows that a manager manages an object, where the parents of an object come from, and which key signs decisions ([D75](../design/design-backlog.md)). They also leave open which changes the policy service refuses, and how access that somebody passes on stays within their own ([D76](../design/design-backlog.md)). This record proposes answers to both.

**One rule here is the project owner's decision,** of 2026-12-22 (Q15): when a person is revoked, the access that they passed on stays (rule 10). **Everything else is Claude's default,** and Claude drafted this record. Merging it accepts it.

**This record says of each rule whether it is *built on the host*, *planned* or *open*.** Two libraries are built, and tested on the host:

- `crates/policy` (`aspis-policy`), without Cedar. The realm registry (C36) uses it too, and may not have `std`.
- `std-programs/policy-load` (`aspis-policy-load`), the one crate that hands Cedar anything ([0090](0090-a-small-std-for-the-policy-engine.md), rule 9).

**No server uses them yet.** The PDP program still asks itself three questions and ends.

**Terms.** A **static policy** names everything itself. A **template** has blanks for a principal and an object. A **grant** is a template with the blanks filled in ([0018](0018-cedar-policy-language.md), rule 2). A **fragment** is the Cedar schema of one interface major ([0085](0085-cedar-schemas-and-the-authzen-profile.md), rule 1).

Options weighed:

- **One set of policies or two.** Cedar could hold static policies and templates in one set. Then an old template could take the room that a new `forbid` needs, and what the policy service accepted might not fit a PDP. So there are two (rule 5).
- **A check at the write that a policy is fast enough.** It would measure the machine and its load, and could stop an urgent `forbid`. It isn't done (rule 12).
- **Cedar's symbolic analysis in CI** (continuous integration), to prove that the realm's rules hold. It needs an outside theorem solver as a tool. Checks of a policy's form take its place (rules 8 and 11).

## Decision

1. **Two servers over two shared libraries.** *The libraries are built on the host. The servers are planned.*
   - What both servers must agree on is written once: how the tree is read, who may act, which groups somebody is in, which grants apply, what a schema says, and when one template narrows another.
   - Each server is a library first, tested on the host against a model of the kernel. Its program is thin.
   - `aspis-policy` reads through a trait, `Records`. A replica's tree has it, and so does a tree with a set of changes over it. So the policy service and the registry can ask about a tree that isn't there yet.
2. **The PDP is an active server with one thread, and calls nobody who asks it.** *Planned.*
   - [0051](0051-scheduling-timers-and-deadlines.md), rule 3 wants it passive, on its caller's budget, unless a later record says why it can't be. **It can't:** a passive server takes no long messages and calls no other server. AuthZEN's texts are up to 65,536 octets, and the PDP needs the tree and the date. A caller's budget of 1 ms in 20 would also never pay for a long decision ([0090](0090-a-small-std-for-the-policy-engine.md), rule 12).
   - **It calls three servers:** the authorization service, the time service and, at its start, the entropy service. None of them, nor what they call, may ask a PDP anything. Two servers with one thread each would wait for each other. The name service will ask the PDP from C39 on, so the PDP never calls the name service.
   - Each of these calls ends after 1 second. Between calls the replica takes one step at a time.
3. **A manager may ask about the types that it manages.** *Planned.*
   - The role in the manager's bind grant names a row of a table in `crates/policy`: at most 16 object types, and whether it may search. An unknown role is refused at the bind.
   - A question about an object of another type is denied. An error would tell the caller more, and would break a batch.
   - **Two managers of one type can't be told apart.** One can ask about the other's objects, and learn who has access. It gains none, since each manager enforces answers for its own objects alone.
4. **Principals, groups and parents.** *Built on the host.*
   - Everything about a principal comes from the tree. A principal that is missing, revoked or not active is denied, and so is a question that names one. The same holds for a group that is missing or revoked. **One exception:** a node that is `admitted` may ask for `aspis.ca/1/enroll`, and for nothing else.
   - **An owner that was revoked closes the object to everybody.** That is [0085](0085-cedar-schemas-and-the-authzen-profile.md), rule 13 as it stands. *Open:* whether it should count as revoked and in no group, so that others keep their access. The project owner is asked. One function says it.
   - **If the question is about a principal or a group, its groups come from the tree too,** whoever asks. So `forbid (principal, action, resource in <a group>)` protects that group's members from everybody. Their state doesn't count there, or nobody could make a suspended person active again. One that is missing or revoked denies.
   - Groups go up 8 levels, by the shortest way. An answer rests on at most 512 records, and a question brings at most 8,192 memberships. Past a limit the call fails, and is never answered in part.
   - **The levels above an object's direct parents come from a table in the PDP's own memory.** The name service fills it from C39 on, and the PDP never asks for it. A directory that isn't in the table denies. So in M4 every object with a parent is denied. A chain has at most 64 levels.
5. **Which policies Cedar gets, and in what order.** *Both sets are built on the host. The decision in two parts is planned.*
   - **Two sets.** The static policies are at most 48, those that ship included, and are built whole from the tree, in the order of their paths, whenever one of them changes. The templates are a cache with half of the limits, which is emptied when it is full. At most 128 grants are linked at once.
   - **The policy service builds the static set with the same function** before it writes. No earlier set and no template takes part. So what it accepts always fits a PDP.
   - **The static policies are asked first.** A `forbid` that holds denies, and so does any error. A `permit` that holds permits. Only if nothing was decided are the grants looked at, on the object and on what is above it, in parts of at most 128, until one permits.
   - **An error in a grant's condition leaves out that grant alone.** Otherwise somebody who may pass access on could shut a person out, with a condition that overflows. A `permit` left out gives nobody anything.
   - **A static policy or a fragment that can't be read stops everything:** each question is denied until a tree comes that can be read. What is missing might be a `forbid`. A template that can't be read gives nothing.
6. **The schema, and questions.** *Built on the host.*
   - All fragments are read and joined by one function, for both servers, with limits that are checked before Cedar sees a text ([0090](0090-a-small-std-for-the-policy-engine.md), rule 9).
   - An object's attributes become the types that the schema declares, by [0085](0085-cedar-schemas-and-the-authzen-profile.md), rule 3. An attribute that is missing, undeclared, of another type or too large denies. An action or a type that no fragment declares is a mistake of the request, `bad_request` with the fault `shape`.
   - `"@7"` becomes the name of the value 7, and `"@<bits>"` the names of the flags in it, if the PDP's schema has them. So a manager built at an older minor sends the same as a newer one.
   - **Such numbers can't make a question larger than a request may be.** One number can stand for 64 flags, so all values of an object's attributes count together, each name as one value. Past 2,560 the call fails with `limit`.
   - Cedar is given everything that an entity is in, and never works it out. The one gap is another manager's object, of which a PDP knows only the ID (rule 8, number 10).
   - **A fragment's methods are only in groups of their own interface and major.** Everything else is refused, since a method inside another one would widen a grant that names that one.
7. **What an answer rests on.** *Planned.*
   - `policies` names the static policies that permitted, or **one grant:** the one that ends last, then the one that was passed on least, then the first by its path. All of them could pass the limit on paths, and one that ends in a minute would end the session in a minute.
   - `depends` names the principal, every principal and group that was read, the grants above the named one, and their templates. Revoking a template has to end the access.
   - **Decisions within a node aren't signed.** Signing waits for a user of it (C61). Then each node has a key for this alone, made by the key service and certified by the genesis key.
   - No text of a request or an answer is logged, only counts.
8. **The policy service refuses thirteen things when a change is written.** *Planned. Built on the host: the strict validation of 1, the form of 2, the limits of 9, and the counts of 12.*

   | No. | Refused |
   |---|---|
   | 1 | What fails Cedar's strict validation against all fragments joined |
   | 2 | A template that isn't a `permit` with `principal in ?principal` and either `resource == ?resource` or `resource in ?resource`, or whose actions aren't those that its record lists |
   | 3 | A static `permit` whose head names neither a principal nor an object, unless it ships with ASPIS |
   | 4 | A change of a protected policy (rule 11), but to the text of this release |
   | 5 | A grant to an external principal, while they may do nothing |
   | 6 | What could lock the administrators out (rule 11) |
   | 7 | A grant whose grantee or template is missing or revoked, or whose grantee isn't active |
   | 8 | A grant passed on that exceeds the one above it (rule 9) |
   | 9 | A text over a limit, a 49th static policy, or a set that doesn't load whole |
   | 10 | A test with `in` on another manager's object, of which a PDP knows nothing above it ([0085](0085-cedar-schemas-and-the-authzen-profile.md), rule 13) |
   | 11 | The name of an enum's value or a flag that no fragment declares ([0085](0085-cedar-schemas-and-the-authzen-profile.md), rule 3) |
   | 12 | On one object and in one generation, more than 1,024 grants, more than 768 passed on, or more than 64 beneath one first grant. Revoked ones count |
   | 13 | A grant whose end is past, or that ends later than the one above it |

   - **Why `in ?principal`:** it holds for the principal itself and for every member of a group. With `==`, a grant to a group would give nobody anything.
   - **Why three numbers in 12:** a revoked grant leaves a marker that is never removed ([0016](0016-authorization-sparse-merkle-tree.md), rule 3). With one number alone, somebody who may pass access on could use up an object for everybody.
   - **Its interface is `aspis.policy/1`,** with the number `0x021f`. In M4 whoever has a bind grant with the right role may call it, and no production manifest gives one before C36 needs it. From C39 on it asks its node's PDP about its callers, as any manager does.
9. **A grant that was passed on stays within the one above it.** *The checks are built on the host. Writing such a grant is planned.*
   - It is allowed only if the count of the grant above says so, and its own count is smaller.
   - Its template is the same one, or **narrows** the one above. All three of these hold then:
     - its head reaches no further: `resource in ?resource` is only allowed under the same form, since it would open everything below a directory;
     - it has every condition of the other, and maybe more. Conditions are compared by their shape in Cedar's own tree;
     - each of its actions is one that the other names, or is in a group that the other names. **A list of methods never covers a group,** since a later minor may add a method to the group ([0085](0085-cedar-schemas-and-the-authzen-profile.md), rule 5).
   - **The PDP checks every link again at each decision,** the comparison too. So a policy service with a fault can't give more than the grant above gave. Templates never change, so the PDP may keep the result for a pair (planned).
   - A pair whose narrowing isn't seen is refused, though it might be harmless. The comparison knows no arithmetic and no logic.
10. **Revoking a person leaves what they passed on.** *The project owner's decision (Q15). Built on the host, in the check of a chain. The list is planned.*
    - The check of a link looks at the grant above, never at the state of whoever issued or held it.
    - A revoked person's own grants give that person nothing. **Nobody may revoke them as a clean-up while anything is beneath them,** because that ends the whole branch ([0016](0016-authorization-sparse-merkle-tree.md), rule 2).
    - Revoking a grant is another act, and still ends everything beneath it.
    - For a stolen account, the policy service lists what a person passed on, from each grant's `issuer`. An administrator can end any of it, or all.
11. **No change may lock every administrator out.** *Planned. Built on the host: the shipped texts, and the check that an administrator is left. The first tree doesn't have the two new policies yet.*
    - **Four policies ship and are protected:** the token ceiling; `external-principals`, which forbids external principals everything until C59; and two that let administrators ask the PDP and change policies. Only the text of a new release, or the emergency way, may take their place.
    - **By form:** a static policy that could touch an administrator's call to the policy service is refused, unless it is a `permit` without conditions or its first condition leaves administrators out there. A sample request alone could miss a rule that denies only some tokens. The sample then confirms it.
    - **The price:** no rule of the realm can stop an administrator at the policy service, or ask a stronger login there. Suspending or revoking the person does.
    - The registry must not remove the last active administrator either. `aspis-policy` has the check, and it needs no Cedar. It counts only somebody who can ask a question. It also says no to a set that revokes or deletes `administrators-change`, the one policy that lets anybody change policies.
    - **The emergency way,** which M6 builds, works without Cedar and through neither server. In one set of changes it deletes every static policy that doesn't ship, writes the shipped ones again, and names an administrator. Nobody can tell without Cedar which policy did the harm. That is one reason for the limit of 48: with a group and a person that is 50 changes of the 64 that one set may have.
12. **Time, memory and restarts.** *Planned, and every number is a guess until it is measured on ASPIS.*
    - Between two questions the PDP looks at the caller's deadline, at the count of restores ([0090](0090-a-small-std-for-the-policy-engine.md), rule 8) and at a limit of 2 seconds for a call. Within one question the limit is 4 seconds, looked at between its parts. Past one there is no answer.
    - **Nothing bounds one evaluation by Cedar.** The slowest known takes 3.2 to 3.6 s on QEMU. A decision that never ends is ended with the process, by the root server's liveness check, after 60 seconds. Whoever may write policies can slow a node down.
    - Each program asks for a heap of 48 MiB, 56 MiB in all. **What was measured on the host says that this is a little too small** when everything is at its limits at once (Consequences).
    - Both have the restart class `restart` ([0082](0082-supervision-of-system-servers.md), rule 2). Neither is critical in M4. The PDP becomes critical when binds need it (C39).
13. **Tests.** *Planned, but for those of the two libraries.*
    - The PDP is compared with unmodified Cedar on 10,000 questions about made-up realms for each change ([0068](0068-the-fuzzing-and-differential-testing-gate.md), rule 9). The other side asks Cedar once, with everything, and never sees the tree.
    - Two parsers get fuzz targets: the reader of requests (`authzen-request`), and a fragment's way to Cedar (`schema-text`). **Both parsers exist, and neither target does.**

## Consequences

- **D75 and D76 have a proposed answer.** They are settled when this record is accepted.
- **Nobody can use either server as a person in M4.** The token ceiling refuses each request without a token, and tokens come with C38.
- **Measured on the host, on 2026-12-23,** with ASPIS's heap and half of the program's stack of 1 MiB. Nothing of it ran on ASPIS:

  | What | Heap at most | Kept | Time on the development Mac |
  |---|---|---|---|
  | All committed fragments, joined | 0.8 MB | 0.5 MB | 3 ms |
  | Fragments at the limits, joined | 8.4 MB | 4.6 MB | 13 ms |
  | Strict validation of one policy, or of one template | 0.8 MB | nothing | 11 ms, and 344 to 438 ms |
  | Whether one template narrows another | 0.8 MB | nothing | 1 ms |
  | The largest questions, with the answer | 5.8 MB | nothing | 12 ms |

  - **The least stack that was enough was 288 KiB,** for comparing two templates. No limit had to shrink for the stack.
  - **At all limits at once,** static policies, templates, schemas, one load and one request take about 27 MB. Two full trees come on top, by a guess 24 MB. So 48 MiB is a little too small, and C32 has to choose what gives way. The memory's limit never grows quietly.
- **Records that change when the servers are built.** None of these edits is made here:
  - [0018](0018-cedar-policy-language.md), rule 5: an error in a grant leaves out that grant alone. Rule 7 and Consequences: this record has the refusals.
  - [0019](0019-authzen-decision-protocol.md), rule 5: a manager describes only the types in its role. Rule 7: one grant is named, and which key signs.
  - [0051](0051-scheduling-timers-and-deadlines.md), rule 3: the PDP is active.
  - [0070](0070-the-object-id-format.md), rule 5: `0x021f` is `aspis.policy`.
  - [0078](0078-the-realm-namespace-and-path-resolution.md), rule 7: the name service sends directories' parents to the PDP.
  - [0082](0082-supervision-of-system-servers.md), rule 2: the restart classes of both.
  - [0085](0085-cedar-schemas-and-the-authzen-profile.md), rules 5, 7, 8, 9 and 13: how the audit log shows that access grew, templates in `depends`, one grant in `policies`, the shipped policies, and errors in grants.
- **A person who leaves can close things to others** as long as the question in rule 4 is open. No interface has an owner attribute yet.
- **The emergency way has no chunk in the build plan yet.**
- **`policy-text` owes its hour of processor time again,** since the crate behind it changed. So does `authzen-answer`.

## References

- [0016](0016-authorization-sparse-merkle-tree.md), [0018](0018-cedar-policy-language.md), [0019](0019-authzen-decision-protocol.md), [0051](0051-scheduling-timers-and-deadlines.md), [0068](0068-the-fuzzing-and-differential-testing-gate.md), [0070](0070-the-object-id-format.md), [0072](0072-the-bind-interface-and-bootstrap-binding.md), [0078](0078-the-realm-namespace-and-path-resolution.md), [0082](0082-supervision-of-system-servers.md), [0084](0084-the-authorization-trees-format.md), [0085](0085-cedar-schemas-and-the-authzen-profile.md), [0090](0090-a-small-std-for-the-policy-engine.md)
- [AuthZEN Authorization API 1.0](https://openid.net/specs/authorization-api-1_0.html), Final
- Cedar: [validation, and what it doesn't rule out](https://docs.cedarpolicy.com/policies/validation.html); [annotations in a schema](https://docs.cedarpolicy.com/schema/human-readable-schema.html)
