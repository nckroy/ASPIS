<!-- SPDX-FileCopyrightText: 2026 Nicole Roy -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# 0085. Cedar schemas from the IDL, and the ASPIS AuthZEN profile

- **Status:** Proposed
- **Date:** 2026-12-21, updated 2026-12-25

## Context

Every permission in a realm is a Cedar policy ([0018](0018-cedar-policy-language.md), rule 1), and every decision is asked for and given in AuthZEN's messages ([0019](0019-authzen-decision-protocol.md), rule 1). Two things between them were left open, and the [design backlog](../design/design-backlog.md) asks for both:

- **D73** asks how the ASPIS interface definition language (IDL) becomes a Cedar schema: the entity types and their attributes, action groups across majors, and what `discover` is evaluated against. The call-language specification asks the same in detail ([L12](../design/call-language.md#l12-cedar-schema-details), [L44](../design/call-language.md#l44-object-types-in-cedar)).
- **D74** asks for ASPIS's profile of AuthZEN: the binding over RPC (remote procedure call), the context's keys, who works out the ceiling a token's scopes set, how a remote caller's token travels, and publication.

C31 builds both ([build plan](../design/build-plan.md)). The policy decision point (PDP, C32), the policy service (C33) and the realm ceremony (C35) read what it makes.

### What accepted records already fix

- **The schema comes from the IDL.** Methods become actions, action groups become action groups, and object types become entity types ([0018](0018-cedar-policy-language.md), rule 4; [0067](0067-the-aspis-idl.md), rule 3).
- **Names.** A type name becomes a Cedar entity type by writing each `.` as `::`. Every action is a quoted string in the one namespace `aspis`, such as `aspis::Action::"aspis.catalog/1/watch"`. A group belongs to one major ([0063](0063-names-and-the-canonical-call-text.md), rules 7 and 8).
- **AuthZEN's JSON travels unchanged** ([0019](0019-authzen-decision-protocol.md), rule 2). The PDP finds out about principals itself, and a manager may describe only what it manages (rule 5).
- **A token's scopes are an upper bound**, enforced by a realm-wide `forbid` policy ([0019](0019-authzen-decision-protocol.md), rule 8; [0015](0015-jwt-tokens-and-oidc-identity.md), rule 3).
- **Calls carry no token.** A session is bound once with one ([0015](0015-jwt-tokens-and-oidc-identity.md), rule 1).

### Facts checked on 2026-12-21

- **AuthZEN Authorization API 1.0** is an OpenID Final Specification of January 2026, and the newest. The working group's drafts on obligations and access requests are left alone, and so are the names they use.
- **The `cedar-policy` crate 4.16.0**, of 2026-12-16, is the newest. It implements Cedar language 4.7 and deprecates partial evaluation, permissive and partial validation, and entity manifests. ASPIS uses none of them.
- **How Cedar joins fragments**, seen in a prototype with 4.16.0. Fragments that share a namespace join. One text that opens a namespace twice is a parse error. A join fails when a type or a parent is declared nowhere, or when a type or an action is declared twice. An empty list of resource types is a parse error. `aspis::file` beside `aspis::file::version` is accepted.
- **A `forbid` that errors is skipped.** Cedar leaves out a policy whose evaluation errors, whichever kind it is. So a ceiling that reads a token which isn't there fails open. Strict validation refuses that policy, but it passes two others: a sum of two attributes can overflow, which is an error, and so is reading an attribute of an entity that isn't loaded. A test for a group is false, with no error, when the entity isn't loaded.

### Options weighed

- **The schema's shape.** One plain fragment for each interface major, joined with the others (chosen). One schema built whole gives the catalog nothing to check for one publisher. Cedar's own linked fragments let a file stand alone, but linking refuses to enlarge a type's ancestors, so a new parent in one interface would break others.
- **Which types an action applies to.** Cedar wants the list on the action, and an interface such as `aspis.base/1` is served by almost every type, so its own file can't hold it. The type says what it implements, and the join works out the lists (chosen). The other choice, leaving the lists out, turns off validation of what a policy says about a resource.
- **The binding.** The JSON as text in an IDL interface (chosen). The same content as IDL structs is faster and safer to read, but it goes against [0019](0019-authzen-decision-protocol.md), rule 2.
- **Unknown members in an answer.** Refused in a permit, ignored in a denial (chosen). Ignoring them everywhere could drop a condition on a permit that a newer PDP sends.

Claude drafted this record from the research for milestone M4 (the first node of a realm). Its choices are Claude's defaults, not the project owner's decisions, except the two below.

**The project owner decided two things in it:**

- **Q16, on 2026-12-22: may access grow when an interface grows?** Yes. A minor may add a method to an action group, and everyone who was granted the group then gets the method. Each time is recorded and printed for review (rule 5). The question is looked at again before M7. If the answer changes then, a grant has to record the minor it was made at, and rules 1 and 5 change.
- **What becomes of a removed person's things, on 2026-12-24?** They stay open to everybody else who had access. The owner counts as "revoked" and as a member of no group, and a policy can name that state. The question named the cost: a rule that forbids something because of the owner's group stops working for that owner's things on the day they are removed, unless it says "or whose owner was revoked" too. Rule 13 has it, and says there which parts are Claude's defaults.

The project owner decided on 2026-12-22 that dependencies may also be under 0BSD, Zlib and Unicode-3.0 ([0008](0008-mpl-2.0-license.md), rule 4). Cedar's newer dependencies use the last two. Nothing in this record ships them. Rule 12 names one more license, which a test tool's build needs.

## Decision

1. **One schema fragment for each interface major.**
   - The IDL compiler reads a major at its newest minor, since minors only add, and writes its fragment as plain Cedar schema text. It is committed beside the IDL file, as `v<M>.cedarschema`, and CI (continuous integration) regenerates and compares it: `cargo xtask idl` runs `idlc schema`.
   - **A major with neither methods nor object types** has nothing to say to Cedar, and gets no fragment.
   - **Whoever writes fragments joins them.** Which types an action applies to comes from every file in the set, so the compiler takes the whole set and writes all its fragments. A PDP only loads plain Cedar and joins it.
   - **A new type rewrites other fragments.** When a type that implements an existing interface arrives, that interface's fragment changes too. Both are written in one batch, so no signed root holds half of the change ([0016](0016-authorization-sparse-merkle-tree.md), rule 4).
   - **The join refuses**, and names the interface at fault: a type declared twice; a parent or an `[entity(...)]` type declared nowhere; `implements(...)` of an interface that isn't in the set or has no actions; the same major twice; a type under `aspis.` from an interface that isn't under `aspis.`; and any declaration of `aspis.principal` or `aspis.group`. Who owns any other prefix is D110's.
   - A fragment is at most 49,152 octets. Its comment lines count. The compiler stops at the first octet over that, because structs inside structs are written in place and can grow very long.
   - **Nothing in the schema says that a fragment is missing,** unless another fragment names a type in it. A PDP that must notice one needs a list of them, which C30a and C33 keep.
2. **Two additions to the IDL** ([0067](0067-the-aspis-idl.md), rule 5).
   - **`implements(name/major, ...)`** on an object type names the interface majors that objects of the type serve. A file's own interface isn't implied: leaving it out fails closed, since no policy can then allow the action on that type. The list is fixed once published. Letting it grow in a minor later would break nothing.
   - **`[entity(type)]`** on an object type's own attribute, of type `id` or `seq<id, N>`, says that the ID is an entity of that type. Then a policy can say `resource.owner == principal`. Any other ID is a string to Cedar.
3. **What each attribute type becomes.** An object's attribute takes `since`, `deprecated` and `entity`, and no other IDL attribute. A sensitive value must not reach a policy or a PDP.

   | IDL | Cedar | In AuthZEN's JSON |
   |---|---|---|
   | `bool` | `Bool` | `true` or `false` |
   | `u8` to `u32`, `i8` to `i32` | `Long` | a number |
   | `i64`, `u64` | `Long` | a string of decimal digits |
   | `string<N>` | `String` | a string |
   | `uuid`, and `id` without `[entity(...)]` | `String` | its text form |
   | `id` with `[entity(t)]` | the entity type | `{"type":"t","id":"..."}` |
   | `enum` | `String` | the value's name, or `"@7"` for an unknown one |
   | `flags` | `Set<String>` | the names, and unknown bits together as one `"@<bits>"` |
   | `seq<T, N>` | `Set<T>` | an array |
   | a struct | a record | an object |
   | `T?`, as a field | an optional attribute | left out when absent |

   - **Refused by the compiler**, wherever they sit, through aliases, structs and imports: floats, `bytes`, `array`, unions, capabilities, slots, a sequence of optional elements, and a struct with a `[sensitive]` field. It also refuses an object type that no request could hold, by the limits of rule 6: one with over 63 attributes, with a struct of over 64 fields, or with attributes nested over 8 deep.
   - **A `u64` over 2^63 - 1 denies.** Cedar has no number for it. The library of rule 6 refuses to write it, and a PDP that meets one denies.
   - **The fragment lists the names of an enum's values and of flags,** in an annotation before each attribute or field that holds them, also in a sequence: `@values("1=red,2=green")` for an enum, and `@flags("1=read,2=write")` for flags, whose numbers are the bits. They have two names because both can be a set of strings to Cedar, and a policy's text alone couldn't tell which it is. A type without a name gives an empty list, and reserved values are left out. Cedar takes annotations there and doesn't read them, so the schema means the same with them. No interface of ASPIS's has such an attribute yet. The compiler's fixtures do.
   - **Cedar doesn't check such a name in a policy.** To it they are plain strings. So a misspelled one passes validation and never matches.
     - A `permit` then fails closed, and a `forbid` fails open. A `forbid` holds if it lists the values it lets through, not the ones it stops.
     - The policy service (C33) refuses a misspelled one, by the annotation ([0092](0092-the-node-pdp-and-the-policy-service.md), rule 8, proposed). That is built on the host, as a library. Its program is still planned.
     - **A manager that is built at an older minor sends `"@7"`** for a value that a later minor named, and `"@<bits>"` for such flags. `aspis-policy-load` turns both into the names that the PDP's schema has, before Cedar is asked. A value that no fragment names stays `"@7"`, in that one form: no leading zero, and never `"@0"` for flags.
   - **A set keeps no order and no repeats**, so a policy can't ask for a sequence's first element or its length.
   - 64-bit integers are strings, as in the IDL's JSON mapping, because I-JSON (Internet JSON) can't hold them all as numbers.
   - Cedar's entity tags aren't used.
4. **What gets actions.**
   - **Every method of every interface**, but for two kinds. A `[kernel]` interface has no actions, because the kernel never asks a PDP. Neither does an interface of messages the kernel sends ([0063](0063-names-and-the-canonical-call-text.md), rule 3). A `[local]` interface has actions like any other. An object type becomes an entity type whether or not its file's interface has actions.
   - **Each action lists the object types that implement its major.** If none does, no request can use it, and nothing else fails.
   - **`*` is never an action**, and a group covers one major only. A policy that covers two majors names both groups.
   - **`discover`** applies to every object type, and is evaluated against the object being discovered, never against the catalog. Until a catalog interface declares it as a method, the fragment of `aspis.pdp/1` declares `aspis.catalog/1/discover`. C51 confirms the name.
   - **Principals and groups** are `aspis::principal`, whose one attribute is its `kind` (`person`, `service`, `node` or `external`, and `revoked` for an object's owner that was revoked, rule 13), and `aspis::group`. Both can be in a group. They and the context's type are part of `aspis.pdp/1`'s fragment, since that interface defines what a PDP is asked.
5. **A group may grow in a minor (the project owner's decision of 2026-12-22, Q16).**
   - A grant names the group, so it covers a method that a later minor adds to the group.
   - `idlc check` and `idlc lock` print each method that a minor adds to a group an earlier minor has, so that a reviewer sees the widening. It is a note, never an error, and there is none for an interface without actions.
   - The audit log's entry of the change holds the new fragment, and an earlier entry the old one, so the log shows each widening. The policy service also writes each method that joined a group to the kernel log.
6. **`aspis.pdp/1` carries AuthZEN's JSON unchanged, as text.**
   - It has four methods: `evaluate`, `evaluations`, `search_subject` and `search_action`. Requests and answers are at most 65,536 octets each. A PDP that can't read a request, or can't answer it whole, gives the error `bad_request`. The interface takes the reserved number `0x021e` ([0070](0070-the-object-id-format.md), rule 5), and C32 serves and publishes it. Resource search has no method number yet ([0019](0019-authzen-decision-protocol.md), rule 9; C61).
   - Both sides are `[sensitive]`: they hold token claims and other people's access.
   - **One `no_std` library**, `aspis-authzen`, writes requests and reads answers for every manager. It escapes every string, so no attribute's value can add a member to a request. A request that doesn't fit is an error, and never a shortened request. So is one with a string that ASPIS may not hold: the library never replaces a character, since the changed string could match another policy.
   - **Its limits:** 64 questions in a batch, 64 scopes, 64 direct parents, 64 members in an object's `properties` (`@parents` is one of them), and attributes nested 8 deep. **A request holds at most 2,560 JSON values,** its objects and lists included, and 4,096 octets in one string, as it is written there. Without that a small request could take more memory than a PDP has, since one value costs Cedar up to 2,300 octets, and a pattern in a policy could take long to match ([0090](0090-a-small-std-for-the-policy-engine.md), rule 9). The library gives an error past either, and the grammar can count neither. An answer names at most 128 `policies` and 512 `depends`, and a search page holds at most 256 results.
   - **More than 64 questions take several batches.** That is a bind that covers more than 63 methods, since `discover` is a question too, or a long page of a collection. For a bind, the manager sends them all, and a denial or a refused answer in any of them refuses it whole ([0072](0072-the-bind-interface-and-bootstrap-binding.md), rule 3). The answers may come from different trees, which rule 8 allows for. The session's tags are those of all of them, and its end the earliest `expires`.
   - **The reader is strict.** The whole answer must be I-JSON, with no name given twice in one object. Whatever it refuses means no.
   - **Its grammar** is `grammars/authzen.abnf`: the requests as the library writes them, and the answers as a PDP writes them. The reader takes more, such as members in another order. It is a parser at a trust boundary, with the fuzz target `authzen-answer` ([0068](0068-the-fuzzing-and-differential-testing-gate.md), rule 4).
   - **A batch** is checked whole before its first decision counts. AuthZEN's answers carry no index, so a batch with the wrong number of answers is refused. With a semantic that stops early, the answer that stops the batch must be the last.
   - **A manager sends an object's direct parents** as the resource property `@parents`. No attribute's name can begin with `@`, so none can collide with it. A PDP that can't complete the chain above them denies. How a manager learns that its object was linked or unlinked is C39's.
7. **One member, `aspis`, in AuthZEN's context.** A reader has one place to look, and nothing collides with AuthZEN's drafts.
   - **In a request:** `token`, with the verified claims `iss`, `scopes` and `exp`, and `acr` and `auth_time` when the token has them; `channel`, `"local"` or `"remote"`, with the remote `node`; and `min_epoch`, the oldest tree the caller accepts.
   - **In an answer:** `policies`, `depends` and `epoch`; on a permit `expires`, when something it rests on ends by itself; and on a denial `step_up` (`acr_values` and `max_age`) and `reason`.
   - **Not there yet:** the federation topology and the trust marks that [0018](0018-cedar-policy-language.md), rule 3 also names. No verified token brings them before C59, which adds them to both sides as optional members. Until then no policy can name them. The tree's epoch isn't in Cedar's context either: a PDP checks it before it asks Cedar, and no policy reads it.
   - **Every integer** in `aspis` is a string of digits, as rule 3 writes 64-bit integers.
   - **A permit** needs `policies`, with at least one path, `depends` and `epoch`, and its epoch isn't below `min_epoch`. Its `expires`, if it has one, is in seconds since 1970. A permit with a member that the reader doesn't know, or with a hint that belongs to a denial, is refused.
   - **A denial** needs nothing more, and one with unknown members is still a denial. One whose known members have the wrong shape is refused, which is no permit either. A `step_up` has at least one of its two members, as RFC 9470 (step-up authentication) has them. Unknown members outside the context are ignored, as AuthZEN asks (section 10.1.1).
8. **A session rests on everything its permit relied on.**
   - `policies` holds the policies that determined the decision. When grants permit, it names one of them, though several may ([0092](0092-the-node-pdp-and-the-policy-service.md), rule 7, proposed). `depends` holds the rest: every other record of the tree that the PDP loaded for the decision. Those are the principal; every principal and group that an `[entity(...)]` attribute or `context.node` names; the groups of each of them, at every level; the grants above a grant that was passed on; and the templates of the named grant and of those above it.
   - Both are lists of paths in the authorization tree: a tree's number and a key, 33 octets, written as 66 lowercase hex digits, of which the first is `0`. [0084](0084-the-authorization-trees-format.md), the authorization tree's format, defines them. It is proposed too.
   - **A manager tags each session with both lists.** When a new root changes or removes any path in either, or changes any realm-wide policy, a new one included, the manager ends the session if the path was revoked, and otherwise asks again ([0019](0019-authzen-decision-protocol.md), rule 8; [0016](0016-authorization-sparse-merkle-tree.md), rule 6). So taking a person out of a group ends what the group gave them, which the determining policies alone would miss. **One case is an exception,** as the project owner decided on 2026-12-24: if all that was revoked is principals whom only an attribute of the object names, such as its owner, the manager asks again there too, and ends the session only if the answer is no (rule 13).
   - **A permit older than the manager's tree makes no session.** While a request is on its way, a new root may revoke what the answer rests on. The manager has then ended the sessions it touches, and this one doesn't exist yet, so nothing would end it. So before it makes a session, a manager compares the permit's epoch with the newest root it has applied, with no other root applied between the two steps. If the permit is older, it asks again, with that root's epoch as `min_epoch`. The library does the comparison: `Asked::at_least`.
   - **`expires`** is the earliest time at which something in either list stops counting by itself, such as a grant with an expiry date. The tree doesn't change at that moment, so no path would tell the manager. It asks again then, or ends the session. The PDP leaves the member out when nothing expires. Managers' readers refuse a permit with a member they don't know, so it is here from the start.
   - A PDP that can't fit every path refuses the call. It never shortens `depends`.
9. **The token ceiling is one realm-wide `forbid`.**

   ```cedar
   forbid (principal, action, resource)
   unless {
     (context has token && context.token.scopes.containsAny(context.action_scopes))
     || (!(context has token)
         && principal.kind == "node"
         && action in [aspis::Action::"aspis.ca/1/@enroll", aspis::Action::"aspis.ca/1/@renew"])
   };
   ```

   - **The PDP works out `action_scopes`**, the names that would cover the action: the method and each of its groups. It never takes them from the caller, and it ignores an `action_scopes` or an `epoch` that a caller sends.
   - **A scope with `*` covers every method of its major,** in a group or not, and no other major ([0099](0099-the-token-profile-and-login.md), rule 10, proposed). So `action_scopes` also has `<interface>/<major>/*`. *Planned:* the PDP doesn't put it in yet, so such a scope covers nothing until then.
   - **`context has token` is needed.** With no token, the shorter form errors, and Cedar skips a `forbid` that errors. A request with no token is denied, but for the next one.
   - **A node asks for its certificate without a token** ([0095](0095-admission-enrollment-and-the-rpc-ca.md)). It has none before it is in the realm. So the ceiling leaves the two actions of `aspis.ca/1` to nodes that show no token. It names actions, and not the connection that a question came over: the founding node asks on its own machine, and a node that joins has no node connection yet. A token that is there still counts, so one without the scope denies.
   - A grant's template lists its actions as methods and groups, never `*`.
   - Four more policies ship: one that forbids external principals everything, two that let administrators ask the PDP and change policies ([0092](0092-the-node-pdp-and-the-policy-service.md), rule 11), and `nodes-certify`, which permits every node those two actions. A realm that wants no node to come back by itself takes the last one away. The policy service asks it to say that it means that (`needed`).
10. **A stale tree** gives the system error `tree_too_stale` over RPC ([0065](0065-typed-errors-and-minor-versions-on-the-wire.md), rule 6). Over HTTPS, which has no such error, it is a denial whose `reason` is `tree_too_stale`.
11. **A remote caller presents its token once,** when it binds to the PDP, and then uses the session. Calls carry no token, as [0015](0015-jwt-tokens-and-oidc-identity.md), rule 1 says.
12. **Checked against Cedar itself, on the build host.**
    - **The policies that ship** with the realm ceremony's tool are validated there, in Cedar's strict mode. The ceremony fills in names only, so the node needs no validator for it (C35).
    - **Cedar is the oracle, never a dependency of the shipped code of this record.** A test crate in the `fuzz/` workspace, with a lock file of its own, loads every fragment with unmodified `cedar-policy` 4.16.0. It checks that they join, that the table of rule 3 holds value by value, that every name of [0063](0063-names-and-the-canonical-call-text.md) is one to Cedar, that a request the library writes becomes the entity it describes, that the compiler's limits on an object type are the library's, that rule 9's ceiling denies when it should, and that Cedar alone allows in the cases that rule 13 is for. The engine itself ships in a workspace of its own, with a small `std` ([0090](0090-a-small-std-for-the-policy-engine.md), proposed; C26a).
    - **One license outside [0008](0008-mpl-2.0-license.md), rule 4's list** comes with it: that of `ar_archive_writer`, Apache-2.0 with the LLVM exception. It runs only while that test crate is being built, and nothing of it ships. It is a named exception in `fuzz/deny.toml`, for one version, as Claude's default: the project owner hasn't been asked about it. `foldhash` 0.1.5, under Zlib alone, comes with it too, and rule 4 allows that. Two exact pins hold Cedar's own dependencies to the versions that ship with the policy decision point: `serde_json` 1.0.157 and `unicode-normalization` 0.1.26. Until C26a they were 1.0.153 and 0.1.25, from before rule 4 allowed Zlib and Unicode-3.0. `serde_json` had to move: below 1.0.157 it has three published flaws, one of them a stack overflow past its limit on depth.
    - The profile is published in this repository from C31, and offered to the AuthZEN working group once C61 has used it over HTTPS.
13. **The PDP denies when Cedar couldn't judge every policy as it was meant.** C32 built this, on the host.
    - **Any error that Cedar reports in a static policy,** a `permit` or a `forbid`, makes the answer a denial. A grant whose condition ends in an error gives nothing, and disturbs no other ([0092](0092-the-node-pdp-and-the-policy-service.md), rule 5, proposed). Cedar skips a policy that errors, and strict validation can't rule errors out. Whoever sets an object's `size` could otherwise make `resource.size + resource.weight > 100` overflow, and so switch a `forbid` off.
    - **The PDP loads every principal and group** that the subject, an `[entity(...)]` attribute or `context.node` names, and the one that the question itself is about, with their groups at every level. It denies when it has no record of one, but for an owner that was revoked, below. Cedar's errors aren't enough here: `resource.owner in aspis::group::"banned"` is false, without an error, when the owner isn't loaded.
    - **An ID of any other type** names another manager's object, of which the PDP knows only the ID. A policy may compare it. Reading its attributes is an error, and so denies. What it is `in`, and whether it `has` an attribute, Cedar answers with no and without an error. So the policy service refuses a policy that asks either, also of an entity that the policy names itself ([0092](0092-the-node-pdp-and-the-policy-service.md), rule 8, number 10).
    - **What a removed person owned stays open to the others** (the project owner's decision of 2026-12-24). If an attribute names a principal that was revoked, that denies nobody. To a policy it is an `aspis::principal` with its ID, in no group, whose `kind` is `"revoked"`. The answer rests on its marker, which `depends` names.
      - **The removed person gains nothing.** As the subject, as the node that a question comes from, or as what it is about, a revoked principal is denied, also about what it owns. A grant to it gives nobody anything, and a grant whose condition asks for a group of the owner's gives nothing any more.
      - **Sessions that are open on their things are asked about again.** The owner is in the `depends` of every permit about them, and the removal revokes exactly that path. The project owner decided on 2026-12-24 that the manager then asks again, keeps the session if the answer is still yes, and ends it only if the answer is no. Two accepted rules still say that it ends the session and revokes its capabilities ([0019](0019-authzen-decision-protocol.md), rule 8; [0016](0016-authorization-sparse-merkle-tree.md), rule 6). Their edits are still to be made. No manager follows `depends` before C39.
      - **The cost, which was taken with the decision:** a rule about the owner's groups stops holding for that owner's things on the day of the removal. So does one about its `kind`, since nobody knows any more whether it was a person, a service or an external principal. A rule with `unless` turns around: a `forbid` begins to hold, and a `permit` begins to permit. The PDP doesn't guess that an old rule was meant to go on.
      - **A rule that has to outlast its owner names the state:** `forbid (principal, action, resource) unless { principal in aspis::group::"<administrators>" && resource is aspis::policy } when { resource has owner && (resource.owner in aspis::group::"<group>" || resource.owner.kind == "revoked") };`. The `unless` comes first because the policy service refuses a rule about all objects without it: such a rule could lock the administrators out ([0092](0092-the-node-pdp-and-the-policy-service.md), rule 11). A rule about one type, with `resource is <type>` in its head, needs none. The rule then holds for the things of everybody who was removed, whatever group they were in. One about a single person, `resource.owner == aspis::principal::"<ID>"`, holds before and after.
      - **It holds for every attribute that names a principal,** not only for one called `owner`. The project owner confirmed that on 2026-12-24. And it holds for every principal, since a marker doesn't say what was there. So under `permit … unless { resource.approver in aspis::group::"<contractors>" }`, somebody who was denied is permitted once the approver is removed, whoever owns the object. The rest here is Claude's default. **Only a marker on exactly the principal's own path counts.** Under the marker of a whole authority nobody can tell who was ever in the tree, so there the object is closed to everybody, also if the owner was removed alone before. The marker of one ID doesn't say either whether there ever was a record, so an ID that an administrator revoked unused counts as removed. The policy service writes a line to the kernel log when somebody writes a rule that changes in this way, and when a new fragment makes a stored rule one ([0092](0092-the-node-pdp-and-the-policy-service.md), rule 8).
    - **Any other owner that doesn't count closes the object to everybody:** one that was never in the tree, that is suspended or not active yet, whose record can't be read, that is in a group which is missing or was revoked, or whose ID is a group's. **So suspending an owner closes their things, and removing the owner opens them again.** This is what is built. The project owner decided on 2026-12-24 that the things of somebody who is only suspended stay open to the others too, as with a removed person, and that only the suspended person has nothing. That isn't built yet, and this rule changes with it.
    - **The cost of denying:** one static policy that errors denies every request it applies to, and an object whose owner doesn't count is closed to everyone until its manager names another. C39 confirms that the second is bearable.

## Consequences

- **D73 and D74 are settled** if this record is accepted, and so are the call-language specification's L12 and L44. Its [L11](../design/call-language.md#l11-groups-that-grow-in-a-minor) is answered by the project owner's decision on Q16.
- **Records that change with this one:** [0015](0015-jwt-tokens-and-oidc-identity.md) (rules 1 and 3), [0016](0016-authorization-sparse-merkle-tree.md) (rule 6), [0018](0018-cedar-policy-language.md) (rules 3 to 5: the epoch leaves Cedar's context, the schema is one fragment for each major, and an error denies), [0019](0019-authzen-decision-protocol.md) (rules 1, 4 and 6 to 8, and Consequences), [0065](0065-typed-errors-and-minor-versions-on-the-wire.md) (rule 7), [0067](0067-the-aspis-idl.md) (rules 3, 5 and 10), [0070](0070-the-object-id-format.md) (rule 5), [0072](0072-the-bind-interface-and-bootstrap-binding.md) (rule 3) and [0079](0079-base-discovery-and-enumeration.md) (the check of each row). [0063](0063-names-and-the-canonical-call-text.md) (rule 8 and Consequences), 0067's Consequences and [0078](0078-the-realm-namespace-and-path-resolution.md) (rule 7 and Consequences) change only where they called these questions open. The edits are in three commits of their own, so the project owner can refuse them apart from this record. Later ones touch the same lines, so they are reverted newest first. The oldest also binds the number `0x021e`, in 0070 and in `crates/object-id`: whoever reverts it keeps that number, or removes `interfaces/aspis/pdp/` too, or the interface check fails.
- **Policies depend on the mapping.** Once policies are written, changing rule 3 means checking every one of them again.
- **A careless publisher can widen access** by adding a method to the wrong group. The printed note and the audit log are the defense.
- **Sessions are asked about more often.** Any change to a realm-wide policy makes every manager ask again about every session. Such changes should be rare.
- **No published interface changes.** The two additions are new forms, and no published interface declares an object type.
- **A set holds about 1,500 object types,** by an estimate. `discover` lists every type in one fragment, and a fragment has a limit (rule 1). Past it the join fails and says so, and never leaves a type out. Splitting the list, or a higher limit, is a later change.
- **The host tests take longer to build.** Cedar adds about 77 seconds to a cold build of the fuzz workspace's tests on the project's Mac, and about 1.1 GB. The product workspace, its lock file and the images don't change.
- **Left to later chunks:** the PDP (C32); checking policies, the names of enums' values and flags in them, and storing fragments (C33, C30a); sessions' tags (C39); what scopes mean (D85, C37); topologies and trust marks (C59); the HTTPS binding and resource search (C61); and object types on the real interfaces, each with its interface's chunk.

## References

- [AuthZEN Authorization API 1.0](https://openid.net/specs/authorization-api-1_0.html), OpenID Final Specification, January 2026: sections 5.5 (the decision's context), 10 (transport) and 10.1.1
- [`cedar-policy` 4.16.0](https://docs.rs/cedar-policy/4.16.0/cedar_policy/), and [Cedar's schema format](https://docs.cedarpolicy.com/schema/human-readable-schema.html)
- RFC 7493 (I-JSON); RFC 8259 (JSON); RFC 6749, section 3.3 (scopes); RFC 9470 (step-up authentication)
- [0014](0014-versioned-object-apis.md), [0015](0015-jwt-tokens-and-oidc-identity.md), [0016](0016-authorization-sparse-merkle-tree.md), [0018](0018-cedar-policy-language.md), [0019](0019-authzen-decision-protocol.md), [0063](0063-names-and-the-canonical-call-text.md), [0065](0065-typed-errors-and-minor-versions-on-the-wire.md), [0067](0067-the-aspis-idl.md), [0068](0068-the-fuzzing-and-differential-testing-gate.md), [0070](0070-the-object-id-format.md), [0072](0072-the-bind-interface-and-bootstrap-binding.md), [0078](0078-the-realm-namespace-and-path-resolution.md), [0079](0079-base-discovery-and-enumeration.md)
- [The call-language specification](../design/call-language.md): [Object types](../design/call-language.md#object-types), [Action groups](../design/call-language.md#action-groups), [The JSON mapping](../design/call-language.md#the-json-mapping)
- [Policy and decisions design note](../design/policy-and-decisions.md)
- [Design backlog](../design/design-backlog.md): D73, D74, D85, D110
