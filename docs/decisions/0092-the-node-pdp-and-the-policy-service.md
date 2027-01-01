<!-- SPDX-FileCopyrightText: 2026-2027 Nicole Roy -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# 0092. The node PDP and the policy service

- **Status:** Accepted
- **Date:** 2026-12-23, updated 2027-01-01

## Context

Every permission in a realm is a Cedar policy in the authorization tree ([0018](0018-cedar-policy-language.md), rules 1 and 2). Two programs work with these policies:

- **The policy decision point (PDP, C32)** runs on every node. An object's manager asks it whether somebody may do something, in AuthZEN's messages ([0019](0019-authzen-decision-protocol.md), rule 3; [0085](0085-cedar-schemas-and-the-authzen-profile.md), rule 6).
- **The policy service (C33)** checks each change of a policy, a grant or a schema before it is written ([0018](0018-cedar-policy-language.md), rule 7).

Accepted records leave open how the PDP knows that a manager manages an object, where the parents of an object come from, and which key signs decisions ([D75](../design/design-backlog.md)). They also leave open which changes the policy service refuses, and how access that somebody passes on stays within their own ([D76](../design/design-backlog.md)). This record answers both.

**The project owner decided these things here:**

- **On 2026-12-22 (Q15):** when a person is revoked, the access that they passed on stays (rule 10).
- **On 2026-12-24:** what a removed person owned stays open to everybody else who had access, and so does what a suspended person owns (both rule 4). An end of the PDP after a restore isn't counted as a crash (rule 12).
- **On 2026-12-26:** the PDP becomes critical once logins depend on it, and on 2026-12-31 that this holds in production too, on nodes that offer a login (rule 12).
- **On 2026-12-31:**
  - A realm starts with the rights of rule 11. A rule about the directories of later and restored nodes is built before a realm has either.
  - No rule can lock the administrators out, and the emergency way shows the text of each rule that it deletes (rule 11).
  - Whoever writes a rule that will change its meaning when a person is removed is told so, and so is whoever adds a fragment that does this to stored rules (rule 8).
  - Any administrator may change the settings of the realm and of its nodes, and every person may choose a shorter time until their own screen locks (rule 11).
  - A server notes whom it refused, and nobody notes who opened what (rule 7).

**Everything else is Claude's default.** Claude drafted this record, and the project owner accepted it on 2026-12-31.

**This record says of each rule whether it is *built*, *built on the host*, *planned* or *open*.** Four libraries are built, and tested on the host:

- `crates/policy` (`aspis-policy`), without Cedar. The realm registry (C36) uses it too, and may not have `std`.
- `std-programs/policy-load` (`aspis-policy-load`), the one crate that hands Cedar anything ([0090](0090-a-small-std-for-the-policy-engine.md), rule 9).
- `std-programs/pdp` (`aspis-pdp`), the PDP itself: one decision, a whole call, and the server of `aspis.pdp/1` around them. It runs in tests, on a model of the kernel.
- `std-programs/policy-service` (`aspis-policy-service`), the policy service itself, over small traits for what is outside of it.

**The PDP runs on ASPIS,** as the program `pdp`, in boot tests (C32). In those named `chain` and `login` it reads its tree from the real authorization service ([0091](0091-the-authorization-service-and-signed-roots.md)), and a manager with the check of [0099](0099-the-token-profile-and-login.md) asks it. The others in which it serves have a stand-in for that service, which does what a client tells it. All of these have a realm whose root key everybody has. No production image has the PDP, since none has the authorization service. The policy service has no program.

**Terms.** A **static policy** names everything itself. A **template** has blanks for a principal and an object. A **grant** is a template with the blanks filled in ([0018](0018-cedar-policy-language.md), rule 2). A **fragment** is the Cedar schema of one interface major ([0085](0085-cedar-schemas-and-the-authzen-profile.md), rule 1).

Options weighed:

- **One set of policies or two.** Cedar could hold static policies and templates in one set. Then an old template could take the room that a new `forbid` needs, and what the policy service accepted might not fit a PDP. So there are two (rule 5).
- **Cedar's authorizer as it is, or one policy at a time.** The authorizer can't be stopped, and one of its answers took 3.2 s on QEMU. It is a loop over an evaluator that Cedar has public. So the PDP has a loop of its own, with a look at the clock between two policies (rules 5 and 12). A test compares it with the authorizer (rule 13).
- **A second thread that answers the root server's liveness check.** It would answer while the first one hangs, so the check would say nothing. It isn't there.
- **A check at the write that a policy is fast enough.** It would measure the machine and its load, and could stop an urgent `forbid`. It isn't done (rule 12).
- **Cedar's symbolic analysis in CI** (continuous integration), to prove that the realm's rules hold. It needs an outside theorem solver as a tool. Checks of a policy's form take its place (rules 8 and 11).

## Decision

1. **Two servers over two shared libraries.** *Built, but for the policy service's program.*
   - What both servers must agree on is written once: how the tree is read, who may act, which groups somebody is in, which grants apply, what a schema says, and when one template narrows another.
   - Each server is a library first, tested on the host against a model of the kernel. Its program is thin.
   - `aspis-policy` reads through a trait, `Records`. A replica's tree has it, and so does a tree with a set of changes over it. So the policy service and the registry can ask about a tree that isn't there yet.
2. **The PDP is an active server with one thread, and calls nobody who asks it.** *Built.*
   - [0051](0051-scheduling-timers-and-deadlines.md), rule 3 wants it passive, on its caller's budget, unless a later record says why it can't be. **It can't:** a passive server takes no long messages and calls no other server. AuthZEN's texts are up to 65,536 octets, and the PDP needs the tree and the date. A caller's budget of 1 ms in 20 would also never pay for a long decision ([0090](0090-a-small-std-for-the-policy-engine.md), rule 12).
   - **It calls three servers:** the authorization service, the time service and, at its start, the entropy service. None of them, nor what they call, may ask a PDP anything. Two servers with one thread each would wait for each other. The name service asks the PDP, and tells it where its directories are (rule 14), in test images so far. So the PDP never calls the name service.
   - **It answers one message, and then does one step of its own work,** also when the next message waits already. There are three sorts of step: one text of new policies is read, the date is asked for, or the replica of the tree takes a step. They take turns, so none can hold up another. A step is one piece (rule 12), or one call of at most 1 second. If the session of that call is gone, closing it can take 1 second more.
   - **That the tree changed** it hears by looking at the authorization service's eventcount five times a second. A process may not have one bound to its main thread. Each run of the service has an eventcount of its own, and what the new run began with moved none. So the PDP asks for the newest root after each new session, and takes an eventcount that is gone for one that moved. If the service is gone for longer, the PDP tries again after 1 second, then after 2, 4 and so on, and at most 30 seconds apart. A revocation can wait for that try.
   - **The date** is asked for every 10 seconds, and goes on with the node's count in between. It is used for at most 30 seconds. Then the PDP has none. A grant that ends some day gives nothing then, and a session with a token is denied, since nobody knows whether either has ended.
   - ***Open:* after a restore or a resume of the machine the date can be too early,** by as long as the machine stood still, and the time service doesn't say so ([0088](0088-time-on-a-node-and-between-nodes.md); `now` in `aspis.time/1`). That lasts until the service has read its hardware clock again, some 10 seconds, and for good on a node without one. The PDP's new run starts at once and keeps a date for up to 10 seconds more, so for about 20 seconds it may permit by a grant or a token that has ended meanwhile. No machine that ASPIS runs on tells it of a restore yet, so today only a boot test can bring this about. It has to be closed with the first that does ([D164](../design/design-backlog.md)). The place is the time service, which could have no date after a restore until it has read its clock again.
3. **A manager may ask about the types that it manages.** *Built.*
   - The role in the manager's bind grant names a row of a table in `crates/policy`: at most 16 object types, whether it may search, and whether it may say where directories are (rule 14). An unknown role is refused at the bind, and so is a bind for the searches or for the group `place` where the row doesn't have them. So a bind that leaves its action groups out, which asks for all, is refused unless the row has both.
   - **Six rows ship:** for the policy service (`aspis.policy`), the certificate authority (`aspis.ca`), the registry (`aspis.registry`), the provider (`aspis.people`, and `aspis.settings` and `aspis.node` for the settings of [0112](0112-settings-of-a-realm-and-of-a-node.md), proposed, which it doesn't serve yet), the name service (`aspis.directory`) and the node manager (`aspis.node`), the last two with C39a. None may search. The name service alone may say where directories are. The chunk that brings a manager adds its row.
   - **What type an object has, the tree says, and not who asks.** The row has the ID of each type, and an object's record in the tree has the ID of its type. If they differ, the question is denied, whatever would permit it. Otherwise a manager could call somebody else's object one of its own, and learn who has access to it. An object without a record is of the type that the manager says. It has no grants, so only a static policy can permit something there.
   - **A type needs its ID before its first object gets a record.** A question about an object that has a record is denied while its type has none. So the chunk that adds a row assigns the ID first. `aspis.policy` has the number `0x1002` ([0070](0070-the-object-id-format.md), rule 5).
   - The types of the objects *above* come from the PDP's own table (rule 4), and the manager's word is compared with that.
   - A question about an object of another type is denied. An error would tell the caller more, and would break a batch.
   - **Two managers of one type can't be told apart.** One can ask about the other's objects, and learn who has access. It gains none, since each manager enforces answers for its own objects alone.
4. **Principals, groups and parents.** *Built.*
   - Everything about a principal comes from the tree. A principal that is missing, revoked or not active is denied, and so is a question that names one. The same holds for a group that is missing or revoked. **Three exceptions:** an owner that was revoked and one that is suspended, both below, and a node that is `admitted` may ask for `aspis.ca/1/enroll`, and for nothing else.
   - **An owner that was revoked closes the object to nobody else.** *The project owner's decision of 2026-12-24.* To a policy it is in no group, and of the kind `"revoked"`, by [0085](0085-cedar-schemas-and-the-authzen-profile.md), rule 13, which also says what that costs, whom it holds for and which owners still close an object. One function says whom it holds for. The revoked are kept apart from all other principals of a question, so whoever asks, the node that a question comes from and whom it is about are read from the tree, find the marker, and are denied.
   - **An owner that is suspended closes the object to nobody else either.** *The project owner's decision of 2026-12-24.* A policy sees it as its record has it, with its kind and its groups, by [0085](0085-cedar-schemas-and-the-authzen-profile.md), rule 13. One more function says whom that holds for, and only the reading of attributes uses it. Whoever asks, the node that a question comes from and whom a new grant names are held to the stricter one, whatever was read first: active, and of a known kind.
   - **If the question is about a principal or a group, its groups come from the tree too,** whoever asks. So `forbid (principal, action, resource in <a group>)` protects that group's members from everybody. Their state doesn't count there, or nobody could make a suspended person active again. One that is missing or revoked denies.
   - Groups go up 8 levels, by the shortest way. An answer rests on at most 512 records, and a question brings at most 8,192 memberships. Past a limit the call fails, and is never answered in part.
   - **The levels above an object's direct parents come from a table in the PDP's own memory.** The managers of directories fill it (rule 14), and the PDP never asks for it. A directory that isn't in the table denies. The name service's role may fill it, and only test images have a name service that does ([0078](0078-the-realm-namespace-and-path-resolution.md), rule 7). In production every object with a parent would be denied for now.
     - It has at most 1,024 directories, of all managers together. **Each entry belongs to the role that wrote it,** and no other may change it or take it away.
     - A chain has at most 64 levels. A move that would make a longer one or a circle is refused when it is written, with everything counted that is below the directory.
     - It is empty when the PDP starts. Then the managers say everything again.
     - **A manager whose change can't be told answers its client all the same,** since the change is stored by then. It asks nothing until it has said what it owes (C39a). So a PDP that is away delays people, and never decides from an old place.
5. **Which policies Cedar gets, and in what order.** *Built.*
   - **Two sets.** The static policies are at most 48, those that ship included, and are built whole from the tree, in the order of their paths. The templates are a cache with half of the limits, which is emptied when it is full.
   - **The policy service builds the static set with the same function** before it writes. No earlier set and no template takes part. So what it accepts always fits a PDP.
   - **When a static policy or a fragment changes, the PDP drops the old ones at once,** and reads the new ones, one text in each step. Until it has all of them each call gets `overloaded`, with a wait of 100 ms. So the old rules are never used with a new tree, and old and new are never in memory together. A new tree that changes neither keeps both.
   - **The static policies are asked first,** one at a time. A `forbid` that holds denies, and so does any error. A `permit` that holds permits. Only if nothing was decided are the grants looked at, on the object and on what is above it: all of them in the order of rule 7, one at a time, until one permits.
   - **A template is asked once for each object in a question,** however many of its grants count there. Its conditions can't name the blanks, so each time would say the same.
   - **An error in a grant's condition leaves out that grant alone.** Otherwise somebody who may pass access on could shut a person out, with a condition that overflows. A `permit` left out gives nobody anything.
   - **A static policy or a fragment that can't be read stops everything:** each question is denied, and each search finds nothing, until a tree comes that can be read. What is missing might be a `forbid`. A template that can't be read gives nothing.
6. **The schema, and questions.** *Built.*
   - All fragments are read and joined by one function, for both servers, with limits that are checked before Cedar sees a text ([0090](0090-a-small-std-for-the-policy-engine.md), rule 9).
   - An object's attributes become the types that the schema declares, by [0085](0085-cedar-schemas-and-the-authzen-profile.md), rule 3. An attribute that is missing, undeclared, of another type or too large denies. An action or a type that no fragment declares is a mistake of the request, `bad_request` with the fault `shape`.
   - `"@7"` becomes the name of the value 7, and `"@<bits>"` the names of the flags in it, if the PDP's schema has them. So a manager built at an older minor sends the same as a newer one.
   - **Such numbers can't make a question larger than a request may be.** One number can stand for 64 flags, so all values of an object's attributes count together, each name as one value. Past 2,560 the call fails with `limit`.
   - Cedar is given everything that an entity is in, and never works it out. The one gap is another manager's object, of which a PDP knows only the ID (rule 8, number 10).
   - **A fragment's methods are only in groups of their own interface and major.** Everything else is refused, since a method inside another one would widen a grant that names that one.
7. **What an answer rests on.** *Built. Signing is planned.*
   - `policies` names the static policies that permitted, or **one grant:** the one that ends last, then the one that was passed on least, then the first by its path. All of them could pass the limit on paths, and one that ends in a minute would end the session in a minute.
   - `depends` names the principal, every principal and group that was read, the template of the named grant, the grants above that one, and their templates. Revoking a template has to end the access.
   - **An answer is whole, or there is none.** More than 512 paths in `depends`, or more than 65,536 octets for a whole batch, end the call with `limit`.
   - `expires` is the end of the named grant or of one above it, whichever comes first. A denial has the epoch, and no reason.
   - **Decisions within a node aren't signed.** Signing waits for a user of it (C61). Then each node has a key for this alone, made by the key service and certified by the genesis key.
   - No text of a request or an answer is logged, only counts. **Whom a manager refused, that manager logs,** with the person's number, and nobody logs who was let in (the project owner's decision of 2026-12-31; [0096](0096-logs-crash-records-and-health-on-one-node.md), rule 2). Such a line stays as long as every other one. The person's number isn't in those lines yet.
8. **The policy service refuses thirteen things when a change is written.** *Built on the host, with a test of each refusal. The program is planned.*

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
   | 9 | A text over a limit, a 49th static policy, a 257th template (rule 12), or a set that doesn't load whole |
   | 10 | A question with `in` or `has` about another manager's object, or about an entity that the policy names itself. A PDP knows nothing of either, so the answer would always be no ([0085](0085-cedar-schemas-and-the-authzen-profile.md), rule 13) |
   | 11 | The name of an enum's value or a flag that no fragment declares ([0085](0085-cedar-schemas-and-the-authzen-profile.md), rule 3) |
   | 12 | On one object and in one generation, more than 1,024 grants, more than 768 passed on, or more than 64 beneath one first grant. Revoked ones count |
   | 13 | A grant whose end is past, or that ends later than the one above it |

   - **One thing is taken, and said.** A policy or a template that asks for the groups or the kind of a principal that an attribute names says something else once that principal is removed ([0085](0085-cedar-schemas-and-the-authzen-profile.md), rule 13). If it doesn't compare that kind with `"revoked"` as well, the service writes it, and one line to the kernel log: which policy or template, and which attributes, each with the whole way to it, as `part.owner`. **A rule may be older than the attribute that it asks for.** So when a fragment is written, each stored policy and template that changes that way from then on, and didn't before, gets a line too. The line comes too when nobody knows whether the change was stored. The policies that ship need no such line. The project owner was offered a refusal of such rules and didn't choose it. **They decided on 2026-12-31 that the writer is told too:** the answer says it, and so does the trial run, `check`, and the rule is still stored. *Decided, not built:* `aspis.policy/1` has no place for it yet, and can still get one, since it is unpublished (C33). **Whoever adds a fragment is told the same way** which stored rules change their meaning by it, and not the log alone (the project owner, the same day). *Decided, not built either.*
   - **Why `in ?principal`:** it holds for the principal itself and for every member of a group. With `==`, a grant to a group would give nobody anything.
   - **Why three numbers in 12:** a revoked grant leaves a marker that is never removed ([0016](0016-authorization-sparse-merkle-tree.md), rule 3). With one number alone, somebody who may pass access on could use up an object for everybody.
   - **Its interface is `aspis.policy/1`,** with the number `0x021f`. It is built, and stays unpublished until its first real user has used it: the commands that give and take rights, in M6's second stage. No interface of rights is published before 256 windows and the mouse are in (the project owner, 2026-12-31). `check` makes every check of a change and writes nothing.
   - **A set of changes names the epoch that it makes.** If another writer came first, the service reads the tree and makes every check again, at most 4 times. If an answer is lost, the tree says what became of the set. The same set is never sent twice.
   - **A new minor of a fragment only adds.** All that is stored has to stay valid with it. The same minor is taken again only if its methods apply to more types of objects. These stay as they were, whether or not a stored policy names them:
     - each method and group, the groups of a method, and the types that it applies to;
     - each type of objects, and what its objects may be in;
     - each attribute, each field, and each member of the context: its type, and whether it is optional. A new one has to be optional ([0065](0065-typed-errors-and-minor-versions-on-the-wire.md), rule 10). Otherwise a PDP would deny every question of a manager built at the other minor;
     - the name of each number of an enum's value or a flag. A manager may send the number, and a policy says the name, so a `forbid` would silently stop another value.
   - **An interface's name belongs to one ID.** A fragment is refused if another interface ID has methods under the same name. A method there could join a group here, and nobody would be told, since the fragment that it replaces is another one.
   - In M4 whoever has a bind grant with the right role may call it, and no production manifest gives one before C36 needs it. From C39 on it asks its node's PDP about its callers, as any manager does.
9. **A grant that was passed on stays within the one above it.** *Built on the host. No session can pass a grant on before C39,* since nobody is known as a principal before then.
   - It is allowed only if the count of the grant above says so, and its own count is smaller.
   - Its template is the same one, or **narrows** the one above. All three of these hold then:
     - its head reaches no further: `resource in ?resource` is only allowed under the same form, since it would open everything below a directory;
     - it has every condition of the other, and maybe more. Conditions are compared by their shape in Cedar's own tree;
     - each of its actions is one that the other names, or is in a group that the other names. **A list of methods never covers a group,** since a later minor may add a method to the group ([0085](0085-cedar-schemas-and-the-authzen-profile.md), rule 5).
   - **The PDP checks every link again at each decision,** the comparison too. So a policy service with a fault can't give more than the grant above gave. Templates never change, so the PDP may keep the result for a pair (planned).
   - A pair whose narrowing isn't seen is refused, though it might be harmless. The comparison knows no arithmetic and no logic.
10. **Revoking a person leaves what they passed on.** *The project owner's decision (Q15). Built on the host: the check of a chain, and the list.*
    - The check of a link looks at the grant above, never at the state of whoever issued or held it.
    - A revoked person's own grants give that person nothing. **Nobody may revoke them as a clean-up while anything is beneath them,** because that ends the whole branch ([0016](0016-authorization-sparse-merkle-tree.md), rule 2).
    - Revoking a grant is another act, and still ends everything beneath it.
    - For a stolen account, the policy service lists what a person passed on, from each grant's `issuer`, in pages of 64 (`passed_on`). An administrator can end any of it, or all.
11. **No change may lock every administrator out.** *Built on the host. The first tree has them. The emergency way's tool is planned, and a test makes its set.*
    - **Four policies ship and are protected:** the token ceiling; `external-principals`, which forbids external principals everything until C59; and two for the administrators. `administrators-ask` lets them find the PDP, ask for decisions and search, on it alone. `administrators-change` lets them find the policy service and call what its group `administer` has, and it says which group they are. Only the text of a new release, or the emergency way, may take their place.
    - **Eight more ship and aren't protected.** An administrator can take each away with `needed`, and it does its work for nobody then. But under its name there is never another text. The project owner confirmed on 2026-12-31 that a realm starts with these rights. So only administrators have a directory at first, and nobody else has one, not even of their own.

      | Policy | What it allows |
      |---|---|
      | `nodes-certify` | Every node may ask the realm's certificate authority for its own certificate ([0095](0095-admission-enrollment-and-the-rpc-ca.md)). Without it no node gets one, a renewed one included, until the realm has another policy for it |
      | `administrators-operate` | The administrators may do everything that `aspis.node/1` has, on every node (C39a): also load fonts, take them away and choose the one of its windows |
      | `people-look` | Every person of the realm may see the date, the network, the servers and the fonts of every node, and neither the log nor the clock's control nor the shutdown (C39a). Nor may they load, take away or choose a font, or change anything else there ([0109](0109-fonts-are-bound-late.md), rule 13) |
      | `administrators-directories` | The administrators may be told of directories, look up names, list, change and describe them, in the root directory of the founding node and in what is below it. They may not `mount` another server's directories there |
      | `administrators-people` | The administrators may find the realm's people, and see them and their logins (`discover` of `aspis.catalog/1` and `see` of `aspis.people/1`). Changing them isn't in the schema yet |
      | `people-me` | Each person may find the realm's people, and read what it keeps about themselves (`discover` of `aspis.catalog/1` and `me` of `aspis.people/1`) |
      | `administrators-settings` | The administrators may find, read and change the settings of the realm and of each of its nodes (`discover` of `aspis.catalog/1`, and `read` and `change` of `aspis.settings/1`; [0112](0112-settings-of-a-realm-and-of-a-node.md), proposed) |
      | `people-settings` | Each person may find and read those settings, and choose a shorter time until their own screen locks (`read` and `own` of `aspis.settings/1`) |

    - **The two about settings are for two types of object,** the realm's settings and a node, and the head of a policy can name one type only. So their heads leave the object open, a condition has both types, and the first condition leaves out an administrator's way to the policy service, as "By form" below asks of every policy of a realm's own. That is Claude's default. Four policies with plain heads would do the same, and take two more of the founding's changes.
    - **The ceremony writes all twelve** ([0094](0094-the-realm-ceremony-on-one-node.md), rule 6). Seven of them name one group, the administrators', and `administrators-directories` names a directory too. Their texts have places for these two IDs, and nothing but an object ID can go there. All twelve pass Cedar's strict validation.
    - **Both policies about people permit `discover` too** (C46a). A bind asks for it first ([0072](0072-the-bind-interface-and-bootstrap-binding.md), rule 3), so without it nobody could bind `aspis.people/1`. The command `lusr` needs it. That a person may find the realm's people says nothing of who they are: the provider answers each of them about themselves alone.
    - **A gap that has to be closed: `administrators-directories` names one node's root directory,** the founding node's, by its ID. So it doesn't fit a node that enrolls later. **After a restore it allows nothing on the founding node either:** the node has a new authority then, and its root directory another ID, so nobody but the servers without tokens has names there until the realm has another policy for it. Under this name there is no other text, so that one needs a name of its own, and nobody writes it yet. The project owner decided on 2026-12-31 that a rule for the directories of later and restored nodes is built before a realm has either. *Decided, not designed and not built.*
    - **By form:** a static policy that could touch an administrator's call to the policy service is refused, unless it is a `permit` without conditions or its first condition leaves administrators out there. A sample request alone could miss a rule that denies only some tokens. Samples then confirm it: from this node and from another one, and with and without the claims that only some providers send. **Both are asked of every change that can alter a static policy or a fragment,** also of one that takes a policy away.
    - **The price:** no rule of the realm can stop an administrator at the policy service, or ask a stronger login there. Suspending or revoking the person does. So whoever takes over an administrator's login can change nearly every right until then. The project owner was told so, and kept the rule on 2026-12-31.
    - The login service must not remove the last active administrator either ([0099](0099-the-token-profile-and-login.md), rule 23), and the registry removes no person ([0095](0095-admission-enrollment-and-the-rpc-ca.md), rule 4). `aspis-policy` has the check, and it needs no Cedar. It counts only somebody who can ask a question. It also says no to a set that revokes or deletes `administrators-change`, the one policy that lets anybody change policies.
    - **The emergency way** (C88 in M6, not built) needs the root key's file, its recovery key and the founding node together. It has to be there before the first production release, since it is also the way back when the only administrator has forgotten their passphrase (the project owner, 2026-12-31; [0099](0099-the-token-profile-and-login.md)). It works without Cedar and through neither server. In one set of changes it deletes every static policy that doesn't ship, writes the shipped ones again, and names an administrator. Nobody can tell without Cedar which policy did the harm. **It also shows the text of each policy that it deletes,** so that people can write it again (the project owner's decision of 2026-12-31). Prohibitions go too, while rights given to people stay, so what only a prohibition closed is open afterwards. The size of a set is one reason for the limit of 48: with a group and a person that is 50 changes of the 64 that one set may have.
    - **The emergency way writes no fragments.** All that ship don't fit in one set, and none has to be written again: a fragment only grows (rule 8), so what the shipped policies and a session need stays.
12. **Time, memory and restarts.** *Built for the PDP, and measured on ASPIS (Consequences). For the policy service it is planned.*
    - **The problem:** one thread decides for everybody, a call can't be put aside for another one, and Cedar can't be stopped inside one policy.
    - **The clock is looked at between two pieces.** A piece is what runs without a look: the reading of a request, one question's entities, one policy or template asked, one template loaded, one pair of templates compared, one object's grants read. After the last piece it is looked at once more.
    - **So are the tree's age, and what a permit rests on.** A call can take seconds. If the tree got too old meanwhile, the caller hears `tree_too_stale`. If the token or the grant that permitted something has ended, or the date is no longer known, it hears `limit`. When it asks again, it gets the answer that holds then.

      | What | May cost | When the time is up, the caller hears |
      |---|---|---|
      | One question alone | 4 seconds | `bad_request` with the fault `limit` |
      | A batch of two or more questions, all together | 2 seconds | The same, for the whole batch |
      | A page of a search | 2 seconds, and at most 64 principals or actions | A page with what was found, and a token that goes on from there. If not even one was looked at within 4 seconds, `limit` |
      | A call with a deadline of its caller's | What the deadline leaves, if that is less | `limit`. By then its own deadline has ended the call already |
      | All callers that used some of the time, together. A caller is one bind grant with all its sessions | Half of the PDP's time for as long as they like, in equal parts, and 8 seconds at once | `overloaded`, with the time until it is let in again, if nobody else asks |

    - **What a caller hears is a denial or an error, never a permit and never part of an answer.** A manager takes both as no.
    - **After `limit` for a batch, a manager asks half as many questions at once,** down to one, which then has 4 seconds. 64 is still the most for one call: 64 ordinary questions take 7 ms on the development Mac, so the clock is the limit, and not the number.
    - **Accounts.** What each call took is written down for its caller afterwards. For each 2 seconds that pass, 1 second is taken off again, in equal parts from all who have something written down. A caller is let in while all of them together have less than 8 seconds, or while it has less than its equal part of 8. So one can go over that by one call.
    - **However many callers ask the slowest questions without end, together they get half of the time.** The kernel hands out waiting calls by priority, but a caller that waits as it was told isn't among them. So whoever has the lowest priority gets the rest. If each caller had half for itself, two would have all of it. In the test, a caller that asks little waits at most 26 seconds beside two such callers with higher priorities, and 30 beside three.
    - **The order of refusals:** the caller's account, then policies that are being read, then a tree that is too old, then the request. Nothing of a request is read before the fourth. The methods of rule 14 don't wait for policies, and those of `place` need no tree either. They count in their caller's time like all others.
    - **How long a caller waits, if it comes next:** for the call under way, at most 4 seconds and one piece, and for one step of the PDP's own work. The kernel hands out waiting calls by priority. So the liveness check, which has the highest, comes next. By the longest pieces that were measured on QEMU, that is 5.8 seconds on the development Mac alone, and 7.6 beside much other work. The longest turns seen took 5.0 and 6.2. CI's runners need about 1.6 times as long, so 12 seconds. The check ends a PDP that is silent for 40 seconds, over three times that. It has to be more than twice ([0082](0082-supervision-of-system-servers.md), rule 7).
    - **No piece has a proven bound.** The slowest static policy that was found, and that strict validation accepts, takes 13 ms on the development Mac, and 0.3 s on ASPIS. A decision that never ends is ended with the process, by that check.
    - **Whoever may write policies can slow a node down,** up to `limit` for every question. **But not the way back:** no policy that rule 11 lets in is evaluated for long when an administrator asks to change policies. That question took 0.2 to 0.3 ms with only the policies that ship, and as long beside 43 of the slowest. On ASPIS it takes 3 ms beside them. Whoever may write static policies can also change them again and again, and then the PDP reads them all the time and answers nobody. Only the policy service can stop that.
    - **What isn't prevented:** a caller with a high priority that ignores the time it was told, and calls again at once. Each call costs little, but a long message is copied before the account is looked at. Such a caller is a server of the boot manifest's. The liveness check still comes first.
    - **A caller that has seen a newer tree** than the PDP's hears `tree_too_stale` at once, and the replica looks for a new root in the next step, for such callers at most once a second. That there is a newer tree is only its word, and a look can take a second. So a caller whose tree doesn't come is heard again after 1 second, then after 2, 4 and so on, up to 30. Once the tree has the epoch that it asked for, it begins anew. Each caller has its own wait, so one that makes up epochs can't keep out one that is right.
    - **The count of restores** ([0090](0090-a-small-std-for-the-policy-engine.md), rule 8) is looked at before and after each call and each step. After a restore nothing is answered, and the process ends. So it does when the tree in memory is found damaged.
    - **Memory:** the PDP has a heap of 48 MiB, and 56 MiB in all. A tree may have 8 MiB of records, for both servers. So everything fits at its limits at once, and at least 2 MiB stay free ([0090](0090-a-small-std-for-the-policy-engine.md), rule 11). The policy service is to have the same, and nobody measured it.
    - **Each new fragment has every stored policy and template checked again,** in one call, and meanwhile the policy service does nothing else, revoking included. So a realm has a largest number of templates. 256 was a guess, and is what is built. It should end within 120 seconds, the least `staleness_s` that a realm may set. **By the measurement 256 don't always fit.** At 40 % of a core on ASPIS, with the Mac quiet. When it was busy, all of it took about twice as long:

      | Templates | Time |
      |---|---|
      | 64, 128 and 256 small ones, with an ordinary schema | 0.25, 0.4 and 0.9 s |
      | One small one, with the slowest schema that is known | 0.46 s, so 119 s for 256 and 30 s for 64 |
      | The slowest single one that is known, with that schema | 7.6 s, so 32 minutes for 256 |

      **What is to replace it, as Claude's default:** 64 templates, and a second limit on how long all of them take together, counted as the passes that Cedar's validator makes over each, and as large as eight of the slowest need, about a minute. By number alone only 15 would fit, too few for a realm. *Neither is built.* C33's last step brings them before `aspis.policy/1` is published. Only administrators write templates.
    - Both have the restart class `restart` ([0082](0082-supervision-of-system-servers.md), rule 2). The policy service isn't critical. The PDP is critical on a node that offers a login, in production too (the project owner, 2026-12-26 and 2026-12-31; rule 2 there). So far only the boot test's tables of a login have it so. An end after a restore isn't counted (rule 1 there).
13. **Tests.** *Built.*
    - **The PDP is compared with unmodified Cedar** on 10,000 questions about made-up realms for each change, and on 400,000 in each night ([0068](0068-the-fuzzing-and-differential-testing-gate.md), rule 9). The other side asks Cedar once, with everything, and never sees the tree. They agree on the decision, on what an answer names, on all that it rests on, and on its end. Each question is also asked with a clock that ends somewhere: then there is the same answer or none. Some call an object by a wrong type, and some are about what a revoked principal owned or a suspended one owns, two rules that the other side has by itself.
    - **The limits in time are tested with a clock of the test's,** on which each piece costs what the test says, so no result depends on the machine.
    - **The server is tested on a model of the kernel:** each refusal, policies that change while calls come, a restore at each point, up to three callers that ask slow questions without end beside one with the lowest priority, and one that makes up epochs.
    - **On ASPIS, in QEMU,** boot tests ask the program every kind of question, restore the machine in the middle of decisions, and have everything at its limits at once ([0036](0036-qemu-configuration-and-test-builds.md), rule 5).
    - **With the real authorization service,** in QEMU, the PDP answers from its tree after a founding; after a new run of the PDP, of that service, of the key service and of the storage server; and in a second boot of the disk. On the host, with a modeled clock, that service is stopped at each of the 43 calls that a set makes, and at each call by which the PDP reads the next tree; and it runs with a key service that signs nothing for 700 seconds. The PDP never answers yes from a tree that the service didn't sign, nor later than the realm's 600 seconds after the last confirmation, nor by a grant whose end it has seen.
    - The policy service is tested against the real authorization service and a real replica of its tree, on the host.
    - Two parsers get fuzz targets. **The reader of requests has its own, `authzen-request`,** with two judges: a second reader over `serde_json`, and the managers' library, whatever it writes. It still owes its hour of processor time. The target for a fragment's way to Cedar, with the forms of rules 8 and 11, is `schema-text`.

14. **What the PDP tells managers, and what they tell it.** *Built (C39a). Unpublished, like all of `aspis.pdp/1`, until the login has used it, and until 256 windows and the mouse are in, like the other interfaces of rights. That it counts as one of them is Claude's default.* Two action groups have eight methods beside AuthZEN's four. None of them decides anything.
    - **`follow` is for every manager in the table.** With it a manager notices what becomes of its permits ([0085](0085-cedar-schemas-and-the-authzen-profile.md), rule 8; [0099](0099-the-token-profile-and-login.md), rule 26).
      - `wait_points` gives an eventcount, to read only. It advances with each new tree, and with each directory that was moved or taken away. At that moment the new policies may not have been read yet, so a question can get `overloaded` for a short time.
      - `newest` gives the tree's epoch and root, how long ago it was confirmed as the newest, how long after that the realm lets a node decide from it, and the number of moves.
      - `fates` says of up to 512 paths what became of each since an epoch that the caller names: the same, changed, gone, revoked, revoked with a whole branch, or revoked before that epoch already. It also says whether a static policy or the schema changed. The caller knows the paths already, so it learns no name.
      - `realm` gives the realm's domain and its token keys, with which managers check tokens. A key that can't be read isn't among them.
    - **What changed is remembered for 4,096 paths.** What the PDP doesn't know any more it calls changed. That includes everything from before it last read a whole tree, and after the tree was restored to an older one. So a manager may ask once too often, and never misses a change.
    - **`place` is for the managers of directories** (rule 3).
      - `place` says what a directory is in, or that it is in none, and so moves it. `remove` takes it away.
      - `begin_again` drops everything that this role had said before, and `done` says that all was said again. If something isn't where it was by then, that counts as a move. In between, what is in those directories is denied. *Open:* there is no limit on the time in between.
      - A refusal is `not_placed`, with the reason: the entry is another role's, the table is full, a circle, or too deep.
    - The table and the changes are in memory alone. A new run of the PDP begins without them.

## Consequences

- **The PDP's program gives every answer that `aspis.pdp/1` can give.** Left of C32: its entry in production's boot manifest, once production has the authorization service and ASPIS an enterprise number, and publishing the interface.
- **The PDP can be critical and ask for more than one core** ([0073](0073-the-root-server-and-the-boot-manifest.md), rule 2). With production's shares it doesn't fit on fewer than three beside the servers that it needs. A node with fewer leaves it out, says why and goes on.
- **Measured with the real authorization service, on 2026-12-26,** in QEMU on the development Mac, with a small tree and beside other work, a load of 4 to 36 on its 18 cores: a grant counts 0.6 to 1.3 s after the call that gives it, of which the set itself takes 0.3 to 0.8 s. A node with a new disk gives its first answer 57 to 81 s after its start, the founding of the realm included, and one whose disk has the realm after 29 to 47 s. The PDP had at most 1.7 MB of its heap in use, and 313 KB of its stack.
- **D75 and D76 are settled.** Which key signs decisions between nodes waits for C61 (rule 7).
- **Nobody can use either server as a person in M4.** The token ceiling refuses each request without a token, and only test images have the provider, which issues tokens (C38).
- **Measured on ASPIS, on 2026-12-24:** the PDP in QEMU on the development Mac, with 40 % of a core, and in the last column with 66 %. The Mac has 18 cores. "Quiet" is with a load of 3 to 10 on it, from other builds and boots, and "busy" with 11 to 38. The boots `pdp-times` and `pdp-sizes` repeat it ([0036](0036-qemu-configuration-and-test-builds.md), rule 5):

  | What | At 40 %, quiet | At 40 %, busy | At 66 %, quiet |
  |---|---|---|---|
  | A small question of a client's, there and back | 2.2 to 2.8 ms at best | 3.4 to 4.9 ms at best | |
  | An administrator's question beside 43 of the slowest policies | 3 ms, and 60 the first time | 20 ms, and 120 | 3 ms |
  | A question of somebody else beside the same policies | 0.5 to 0.6 s | 0.9 s | 0.3 s |
  | 64 ordinary questions in one call | 0.3 to 0.4 s | 0.8 s | 0.2 s |
  | A page of 64 principals | 0.07 s | 0.2 s | 0.05 s |
  | 8 of the slowest static policies that strict validation accepts | 2.1 to 2.3 s | 4.0 s, or `limit` | 1.3 to 1.5 s |
  | One object with 1,024 grants of 1,024 templates | 2.8 to 2.9 s | `limit` | 1.5 to 1.6 s |
  | 15 such objects above one another, the most that a tree has room for | 3.2 to 3.6 s | `limit` | 2.3 to 2.7 s |
  | **The largest question, with all else at its limits** (`pdp-sizes`) | 2.0 to 3.9 s | 2.5 to 5.4 s in the test, which gives it 20. Over 4 s it is `limit` on a node | |
  | The longest piece: a question's entities | 0.7 s | 1.6 s | 0.6 s |
  | One object's grants | 0.7 s | 1.1 s | 0.6 s |
  | The PDP's longest turn, a call and a step of its own | 5.0 s | 6.2 s | |
  | From a new root to answers from it, with the largest tree of 8 MiB | 13 to 15 s | 19 to 42 s | |

  - **The slowest questions known come close to the limit of 4 seconds.** On a machine that is busy or a little slower they get `limit`, which is a no.
  - **The heap has 45.0 MB of its 50.3 in use at most,** with everything at its limits and two trees ([0090](0090-a-small-std-for-the-policy-engine.md), rule 11). The most stack that one text needed was 428 KB of 1,048.
- **Measured on the host, on 2026-12-23,** with ASPIS's heap and half of the program's stack of 1 MiB, one by one:

  | What | Heap at most | Kept | Time on the development Mac |
  |---|---|---|---|
  | All committed fragments, joined | 0.8 MB | 0.5 MB | 3 ms |
  | Fragments at the limits, joined | 8.4 MB | 4.6 MB | 13 ms |
  | Strict validation of one policy, or of one template | 0.8 MB | nothing | 11 ms, and 344 to 438 ms |
  | Whether one template narrows another | 0.8 MB | nothing | 1 ms |
  | The largest questions, with the answer | 5.8 MB | nothing | 12 ms |

- **What a call takes, on the development Mac alone,** on 2026-12-24, while other work ran there. The same took 10 to 50 times as long on ASPIS, at 40 % of a core:

  | What | Time |
  |---|---|
  | An administrator's question | 0.2 to 0.3 ms |
  | 64 ordinary questions in one call | 6 to 7 ms |
  | A page of 64 principals | 3 to 4 ms |
  | The largest question's entities, the slowest piece of a call but for a policy | 8 ms |
  | The slowest static policy found that strict validation accepts | 10 to 13 ms. A set holds 8 of them |
  | One object with 1,024 grants of 1,024 templates | 0.1 to 0.2 s |
  | 16 such objects above one another, in a larger tree than one may be now | 1.6 to 1.8 s |
  | Reading new policies: the longest step, a text that Cedar refuses | 36 to 42 ms |
  | The same: joining the fragments at their limits | 18 ms |

  - **One limit shrank for this:** a policy may have 1,000 words, and not 2,000 ([0090](0090-a-small-std-for-the-policy-engine.md), rule 9). A piece of over 60 ms on that Mac was called too long, and refusing 2,000 words took 210.
- **64 questions about people in 16 groups don't fit into one answer.** 47 do, and 26 with 32 groups, since each answer names every group. The caller hears `limit`, and asks half.
- **Records that changed with the PDP's library:** [0018](0018-cedar-policy-language.md), rule 5 (an error in a grant leaves out that grant alone); [0019](0019-authzen-decision-protocol.md), rule 7 (one grant is named); [0085](0085-cedar-schemas-and-the-authzen-profile.md), rules 7, 8 and 13 (one grant in `policies`, templates in `depends`, and errors in grants); and [0090](0090-a-small-std-for-the-policy-engine.md), rules 9 and 12.
- **Records that change as the rest is built.** The edits for the policy service are made: [0018](0018-cedar-policy-language.md), rule 7 and Consequences; [0070](0070-the-object-id-format.md), rule 5, for the number `0x021f`; and [0085](0085-cedar-schemas-and-the-authzen-profile.md), rules 5, 9 and 13. The decision on what a removed person owned changed 0085, rules 4 and 13, and those on suspended owners and on open sessions changed its rules 8 and 13. With the PDP's program came [0019](0019-authzen-decision-protocol.md), rule 5; [0036](0036-qemu-configuration-and-test-builds.md), rule 5; [0051](0051-scheduling-timers-and-deadlines.md), rule 3; and [0082](0082-supervision-of-system-servers.md), rules 1 and 2. This is left:
  - [0019](0019-authzen-decision-protocol.md), rule 7: which key signs.
  - [0082](0082-supervision-of-system-servers.md), rule 2: the policy service's restart class.
- **A person who is removed or suspended closes nothing to others** (rule 4). A suspension changes no rule about an owner, and a removal may. The line in the log about rules that change with a removal is tested on the host, since the policy service has no program yet. No interface has an owner attribute yet.
- **The emergency way is C88 in the [build plan](../design/build-plan.md).** The first production release waits for it (rule 11).
- **`policy-text` owes its hour of processor time again,** since the crate behind it changed. So does `authzen-answer`, and `authzen-request` owes its first one. **`schema-text` owes its first,** with its coverage review.
- **With C39a came rule 14,** the roles of the name service and the node manager (rule 3), the three policies for people on a node (rule 11), and edits of [0078](0078-the-realm-namespace-and-path-resolution.md), rules 5 to 7 and 10 to 12, on how parents reach the PDP and how people are checked.
- **A realm that was founded before them has neither the three policies nor the fragments** of `aspis.node` and `aspis.status`, and nothing adds them. A realm that is older than the commands for fonts ([0109](0109-fonts-are-bound-late.md)) has the older texts of two of them, and refuses those commands to everybody. No realm but the tests' exists yet.

## References

- [0016](0016-authorization-sparse-merkle-tree.md), [0018](0018-cedar-policy-language.md), [0019](0019-authzen-decision-protocol.md), [0051](0051-scheduling-timers-and-deadlines.md), [0068](0068-the-fuzzing-and-differential-testing-gate.md), [0070](0070-the-object-id-format.md), [0072](0072-the-bind-interface-and-bootstrap-binding.md), [0078](0078-the-realm-namespace-and-path-resolution.md), [0082](0082-supervision-of-system-servers.md), [0084](0084-the-authorization-trees-format.md), [0085](0085-cedar-schemas-and-the-authzen-profile.md), [0090](0090-a-small-std-for-the-policy-engine.md), [0099](0099-the-token-profile-and-login.md)
- [AuthZEN Authorization API 1.0](https://openid.net/specs/authorization-api-1_0.html), Final
- Cedar: [validation, and what it doesn't rule out](https://docs.cedarpolicy.com/policies/validation.html); [annotations in a schema](https://docs.cedarpolicy.com/schema/human-readable-schema.html)
