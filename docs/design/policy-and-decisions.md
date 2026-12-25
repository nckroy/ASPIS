<!-- SPDX-FileCopyrightText: 2026 Nicole Roy -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# Policy and decisions: Cedar and AuthZEN

*2026-11-24, updated 2026-12-25. Input to the design session. The decisions it led to are recorded in [ADR 0018](../decisions/0018-cedar-policy-language.md) and [ADR 0019](../decisions/0019-authzen-decision-protocol.md). The bind's shape is in [0072](../decisions/0072-the-bind-interface-and-bootstrap-binding.md). The Cedar schema and the ASPIS AuthZEN profile are in [0085](../decisions/0085-cedar-schemas-and-the-authzen-profile.md), which is proposed, not accepted.*

1. [The tenet](#1-the-tenet)
2. [Where things stand](#2-where-things-stand)
3. [The parts and where they live](#3-the-parts-and-where-they-live)
4. [Mapping ASPIS onto Cedar and AuthZEN](#4-mapping-aspis-onto-cedar-and-authzen)
5. [Flows](#5-flows)
6. [Conflicts and resolutions](#6-conflicts-and-resolutions)
7. [Open questions](#7-open-questions)

## 1. The tenet

Cedar is the realm's policy description language and engine. The AuthZEN wire protocol carries requests for authorization decisions and their answers.

## 2. Where things stand

### AuthZEN Authorization API 1.0

**Status:** OpenID Final Specification, approved 12 January 2026 [AZ-FINAL], [AZ-SPEC].

**Information model** (§5)

- A **subject** and a **resource** each have a required `type` and `id`, plus optional `properties`.
- An **action** has a required `name` and optional `properties`.
- A **context** is optional.
- A **decision** is `{"decision": true|false}`, with an optional `context`.

**APIs**

- Access evaluation, at `/access/v1/evaluation` (§6).
- Batch evaluations, at `/access/v1/evaluations` (§7). The `evaluations_semantic` option takes one of three values: `execute_all` (the default), `deny_on_first_deny` or `permit_on_first_permit`.
- Subject, resource and action search, with opaque-token pagination (§8).

**Metadata:** published at `/.well-known/authzen-configuration`, with optional signed metadata (§9).

**Transport**

- A compliant decision point must implement the HTTPS binding: `POST` with `application/json`, following I-JSON (RFC 7493).
- Other bindings, such as gRPC or CoAP, may be defined as profiles (§10).
- A deny is an HTTP 200 response carrying `{"decision": false}`; HTTP errors are kept separate from authorization outcomes.

**Left open by the spec**

- How an enforcement point authenticates. OAuth is recommended (§2, §11.2).
- Whether enforcement-point-supplied properties are verified (§11.4).
- The format of reasons, obligations and advice in a decision's context (§5.5.2).

### Cedar

- **What it is:** an open-source policy language and engine, accepted into the CNCF Sandbox in October 2025 [CEDAR-CNCF].
- **Implementation:** the SDK is written in Rust. It includes the authorization engine, validator, formatter and CLI [CEDAR-GH]. The project keeps a definitional implementation in Lean and runs differential random testing against it [CEDAR-GH]. The language and its analysis are described in [CEDAR-PAPER].
- **Model:**
  - principal, action, resource and context;
  - `permit` and `forbid` policies, default deny, and `forbid` overriding `permit`;
  - entity hierarchies through `in`;
  - templates with `?principal` and `?resource` slots;
  - schema validation;
  - diagnostics that name the policies that determined a decision.

## 3. The parts and where they live

```mermaid
flowchart LR
    client["Client"] -->|"bind with token"| pep["Object manager (PEP)"]
    pep -->|"AuthZEN over local IPC"| pdp["Node PDP running Cedar"]
    pdp -->|"policies and principals"| replica["Node replica of the authorization tree"]
    pap["Realm policy service"] -->|"validated changes"| authz["Realm authorization service"]
    authz -->|"signed roots"| replica
    ext["External PEP in a joined federation"] -->|"AuthZEN over HTTPS"| rpdp["Realm PDP endpoint"]
    rpdp --> replica
```

| Role | Who plays it in ASPIS |
|---|---|
| Policy enforcement point (PEP) | Object managers, at bind time |
| Policy decision point (PDP) | A server on every node, plus a realm endpoint for outside callers |
| Policy information point | The principal tree (principals, groups: [0018](../decisions/0018-cedar-policy-language.md), rule 3; [0019](../decisions/0019-authzen-decision-protocol.md), rule 5); managers (resource attributes); verified tokens (context) |
| Policy administration point | The realm policy service, which validates changes and writes them into the authorization tree. The realm's authorization service applies them in batches and signs each root ([0016](../decisions/0016-authorization-sparse-merkle-tree.md), rule 4) |

## 4. Mapping ASPIS onto Cedar and AuthZEN

| ASPIS | Cedar | AuthZEN |
|---|---|---|
| Principal (object ID) | `aspis::principal::"<id>"`, member of groups | `subject` `{type: "aspis.principal", id}` |
| Object (object ID, type) | `<object type>::"<id>"`, with the type name's dots as `::` (`aspis::file::"<id>"`), `in` its directory | `resource` `{type: <object type>, id, properties}`, with its attributes and, as `@parents`, its direct parents |
| Interface method (interface, major, method) | `aspis::Action::"<interface>/<major>/<method>"`, in IDL-declared action groups, written `@group` ([0063](../decisions/0063-names-and-the-canonical-call-text.md)) | `action` `{name}` |
| Token claims, channel, remote node | `context` record, of type `aspis::Context` | `context.aspis` |
| The oldest tree the caller accepts | (none: the PDP checks it) | `context.aspis.min_epoch` |
| The names that would cover the action | `context.action_scopes`, which the PDP works out | (none) |
| Grant | Template-linked policy | (none) |
| Determining policies | Diagnostics | `context.aspis.policies` in the decision |
| Everything else the decision relied on | (none: the PDP works it out) | `context.aspis.depends` in the decision |
| When a grant it relied on expires | (none) | `context.aspis.expires` in a permit |

Illustrative policies. The second is the ceiling as [0085](../decisions/0085-cedar-schemas-and-the-authzen-profile.md), rule 9 (proposed) has it, and `fuzz/cedar` checks it with Cedar. The names in the others are placeholders: no interface declares `aspis.io` yet, and principals have no `trust_marks` attribute. The template says `in ?principal`, which holds for a principal itself and for the members of a group, as [0092](../decisions/0092-the-node-pdp-and-the-policy-service.md), rule 8 (proposed) wants it.

```cedar
// Grant template: the read group of version 1 of the io interface.
@id("aspis-io-v1-read")
permit (
    principal in ?principal,
    action in aspis::Action::"aspis.io/1/@read",
    resource == ?resource
);

// Realm rule: no decision exceeds the token's scopes.
@id("token-scope-ceiling")
forbid (principal, action, resource)
unless {
    (context has token && context.token.scopes.containsAny(context.action_scopes))
    || (!(context has token)
        && principal.kind == "node"
        && action in [aspis::Action::"aspis.ca/1/@enroll", aspis::Action::"aspis.ca/1/@renew"])
};

// Realm rule: external principals need the realm's required trust mark.
@id("external-needs-trust-mark")
forbid (principal, action, resource)
when { principal.kind == "external" }
unless { principal.trust_marks.contains("https://federation.example/marks/incident-response") };
```

The ceiling tests for the token first. Without a token, the shorter form errors, and Cedar skips a `forbid` that errors, so the ceiling would fail open. Only a node may go without one, to ask for its certificate ([0095](../decisions/0095-admission-enrollment-and-the-rpc-ca.md)).

An AuthZEN exchange, in the profile of [0085](../decisions/0085-cedar-schemas-and-the-authzen-profile.md) (proposed), rules 6 to 8. A manager asks:

```json
{
  "subject":  { "type": "aspis.principal", "id": "<principal ID>" },
  "action":   { "name": "aspis.file/1/read" },
  "resource": { "type": "aspis.file", "id": "<object ID>",
                "properties": {
                  "owner": { "type": "aspis.principal", "id": "<principal ID>" },
                  "size": "5120",
                  "@parents": [{ "type": "aspis.directory", "id": "<object ID>" }] } },
  "context":  { "aspis": {
                  "token": { "iss": "https://realm.example",
                             "scopes": ["aspis.file/1/@read"], "exp": "1798000000" },
                  "channel": "local", "min_epoch": "4127" } }
}
```

The PDP answers:

```json
{ "decision": true,
  "context": { "aspis": { "policies": ["<tree path>"],
                          "depends": ["<tree path>", "<tree path>"],
                          "epoch": "4127" } } }
```

- **One member, `aspis`,** holds everything of ASPIS's in either context.
- **A tree path** is a tree's number and a key in the authorization tree, as 66 hex digits. The proposed record 0084, the authorization tree's format, defines both.
- **64-bit integers are strings of digits,** because I-JSON can't hold them all as numbers.
- **A permit** may add `expires`, in seconds since 1970, when something it rests on ends by itself.
- **A denial** may add `step_up`, with `acr_values` and `max_age`, and over HTTPS `reason`, for a tree that is too old.
- **A permit with anything the reader doesn't know in its context is refused,** since it may be a condition.
- **The caller never sends `action_scopes`.** The PDP works it out, and ignores one that a caller sends.

`crates/authzen` writes the requests and reads the answers, and `grammars/authzen.abnf` is their exact form.

## 5. Flows

### 5.1 Binding to an object

1. The manager verifies the client's token ([0015](../decisions/0015-jwt-tokens-and-oidc-identity.md)).
2. It sends one batch evaluation to the node's decision point, covering every method the bind asks for, with `deny_on_first_deny`. A bind of more than 63 methods takes several ([0072](../decisions/0072-the-bind-interface-and-bootstrap-binding.md), rule 3).
3. The decision point loads the principal's entity from the principal tree, and those of every other principal and group that the attributes or the context name. It takes the resource's attributes from the manager, after checking that this manager manages the object. It then asks Cedar about the policies in the node's replica: first the realm-wide ones, and if they don't decide, the grants. It denies if it has no record of one of those principals or groups, or if a realm-wide policy errors ([0085](../decisions/0085-cedar-schemas-and-the-authzen-profile.md), rule 13, proposed). An owner that was revoked or is suspended is an exception, as the project owner decided on 2026-12-24: whoever else had access keeps it. A revoked one counts as `revoked` and in no group. A suspended one counts as what its record says, groups included. A grant that errors gives nothing. If the question takes too long, or its caller asks too much, the answer is an error, which the manager takes as no ([0092](../decisions/0092-the-node-pdp-and-the-policy-service.md), rules 5 and 12, proposed).
4. If the permit is from an older root than the newest one the manager has applied, the manager asks again: a revocation may have come in between ([0085](../decisions/0085-cedar-schemas-and-the-authzen-profile.md), rule 8, proposed). Otherwise, on permit, it issues a capability or session tagged with the determining policies and everything else the decision relied on ([0019](../decisions/0019-authzen-decision-protocol.md), rule 8).

Decided: [0072](../decisions/0072-the-bind-interface-and-bootstrap-binding.md). A bind is a call of `aspis.bind/1` on a badged bind capability (rule 1). It asks for action groups, or all of them, and the manager evaluates the methods they cover in one AuthZEN batch, all or nothing, and records the granted set with the session (rule 3). Before the node's first PDP (policy decision point) runs, there is no step 2: the root server hands each client one bind grant per manager its boot manifest allows, the client binds with no credentials, and the manager authorizes by the grant's badge ([0072](../decisions/0072-the-bind-interface-and-bootstrap-binding.md), rule 4; [0018](../decisions/0018-cedar-policy-language.md), rule 5).

### 5.2 Revocation

1. A new signed root arrives with a revoked branch.
2. Each manager ends the sessions tagged with anything under that branch: a policy, a group, a principal, or a grant above one that was passed on. **One exception,** as the project owner decided on 2026-12-24: if all that was revoked of what the session rests on is principals whom only an attribute of the object names, such as its owner, the manager asks again and ends the session on a no ([0085](../decisions/0085-cedar-schemas-and-the-authzen-profile.md), rule 8, proposed). The removed person's own sessions end at once.
3. If the root changed one of those without revoking it, or changed any realm-wide policy, a new `forbid` included, the manager asks for a new decision ([0016](../decisions/0016-authorization-sparse-merkle-tree.md), rule 6). A suspension is such a change: it ends the suspended person's own sessions, and leaves the others theirs.
4. While a manager asks again, the session's new calls wait. If no answer comes in time, the session ends.

A grant that expires changes no root. The permit says when, and the manager asks again then. How long it may ask is open, for C39 ([0085](../decisions/0085-cedar-schemas-and-the-authzen-profile.md), rule 8, proposed).

### 5.3 POSIX permissions

- `ls -l` and `access()` compute mode bits with one batch evaluation: owner, group and other, each for read, write and execute.
- `chmod` writes grant-template links.
- An object whose policies don't reduce to mode bits is shown with the extra ACL marker ([0012](../decisions/0012-posix-compatibility-layer.md)).

### 5.4 External enforcement points

A service in a joined federation ([0017](../decisions/0017-openid-federation-membership.md)) calls the realm's HTTPS decision point:

- it finds the endpoint through AuthZEN metadata;
- it authenticates with an OAuth token whose issuer the realm trusts through the federation.

### 5.5 Search

- **Who can read this object?** Answered by enumerating the object's branch in the grant tree.
- **What can I do here?** Answered by evaluating the actions in the object's interfaces.
- **What can I access?** Resource search, which needs a per-principal index. That comes later.

## 6. Conflicts and resolutions

1. **HTTPS and JSON versus ASPIS RPC.** AuthZEN permits other bindings as profiles. ASPIS defines an RPC binding that carries the same JSON over IPC and RPC. JSON's grammar is ABNF (RFC 8259), which satisfies [0013](../decisions/0013-abnf-for-protocols-and-calls.md). The HTTPS binding remains for callers outside ASPIS.
2. **Trusting enforcement-point attributes.** The spec leaves this open. ASPIS's decision point resolves principal attributes itself. Managers may supply attributes only for objects they manage.
3. **Reasons and obligations are unspecified.** The ASPIS profile defines them, in one context member, `aspis` ([0085](../decisions/0085-cedar-schemas-and-the-authzen-profile.md), rule 7, proposed): the determining policies, what else the decision relied on, the epoch, when a permit expires, and step-up hints on a denial.
4. **Templates can't take an action slot.** Each grant template fixes a set of actions, and the IDL declares the action groups templates use.
5. **Grant keys in tokens versus Cedar's own selection.** Cedar finds the applicable policies itself, so tokens no longer name grant keys ([0015](../decisions/0015-jwt-tokens-and-oidc-identity.md) rule 3). Sessions track the determining policies, and what else the decision relied on, instead ([0016](../decisions/0016-authorization-sparse-merkle-tree.md) rule 6). Scopes become an upper bound enforced by a realm `forbid` rule.
6. **Revoking a permit isn't a deny.** If another `permit` still applies, access continues. A denial that must win uses `forbid`, or a revoked principal leaf. A `forbid` about the group of an object's owner stops holding when that owner is removed, unless it names `revoked` too. While the owner is only suspended, it goes on ([0085](../decisions/0085-cedar-schemas-and-the-authzen-profile.md), rule 13, proposed).
7. **Bootstrap.** Before the first decision point runs, authority comes only from capabilities the root server hands out.
8. **Naming collision.** Cedar's policy analysis is built on SMT solvers (satisfiability modulo theories). In ASPIS documents, "the authorization tree" means the sparse Merkle tree; avoid the abbreviation SMT for the tree.

## 7. Open questions

- The Cedar schema generated from the IDL. Settled by proposed [0085](../decisions/0085-cedar-schemas-and-the-authzen-profile.md), rules 1 to 5. A group that gains a method in a minor widens the grants that name it, as the project owner decided on 2026-12-22 ([call-language L11](call-language.md#l11-groups-that-grow-in-a-minor)).
- The ASPIS AuthZEN profile. Settled by proposed [0085](../decisions/0085-cedar-schemas-and-the-authzen-profile.md), rules 6 to 11 and 13.
- What re-evaluation for new `forbid` policies costs. Proposed [0085](../decisions/0085-cedar-schemas-and-the-authzen-profile.md), rule 8 says when: a change to any realm-wide policy makes every manager ask again about every session.
- A per-principal index for resource search. Decided: [0028](../decisions/0028-discovery-and-realm-catalog.md), rule 8. The catalog's index of published objects is that index.
- Which realm invariants the policy service enforces at write time, and whether Cedar's analysis tools can check them automatically. Answered by proposed [0092](../decisions/0092-the-node-pdp-and-the-policy-service.md): thirteen refusals (rule 8), and checks of a policy's form in the place of the analysis tools (rule 11).
- Whether to sign every decision or only decisions sent across nodes.

## Sources

- [AZ-SPEC] OpenID AuthZEN, Authorization API 1.0 (Final, January 2026): https://openid.net/specs/authorization-api-1_0.html
- [AZ-FINAL] "Authorization API 1.0 Final Specification Approved": https://openid.net/authorization-api-1-0-final-specification-approved/
- [CEDAR-CNCF] AWS Open Source Blog, "Cedar joins CNCF as a Sandbox project": https://aws.amazon.com/blogs/opensource/cedar-joins-cncf-as-a-sandbox-project
- [CEDAR-GH] Cedar on GitHub (engine, validator and Lean specification): https://github.com/cedar-policy
- [CEDAR-PAPER] "Cedar: A New Language for Expressing Fast, Safe, and Analyzable Authorization": https://arxiv.org/pdf/2403.04651
- RFC 8259 (JSON) and RFC 7493 (I-JSON): https://www.rfc-editor.org/
