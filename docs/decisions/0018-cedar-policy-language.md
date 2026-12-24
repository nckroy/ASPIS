<!-- SPDX-FileCopyrightText: 2026 Nicole Roy -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# 0018. Cedar as the realm's policy language and engine

- **Status:** Accepted
- **Date:** 2026-11-24, updated 2026-12-24

## Context

The brief: integrate the Cedar policy language as the realm's policy description and engine.

Cedar is an open-source authorization language. Its model is a principal performing an action on a resource in a context:

- `permit` and `forbid` policies;
- default deny, with `forbid` overriding `permit`;
- entity hierarchies, so a principal can be `in` a group and a resource `in` a directory;
- policy templates with `?principal` and `?resource` slots;
- a schema validator.

The engine is written in Rust. The project keeps a definitional model of the language in Lean and tests the engine against it. Cedar became a CNCF Sandbox project in October 2025 ([design note](../design/policy-and-decisions.md)).

[0016](0016-authorization-sparse-merkle-tree.md) stores permissions in each realm's authorization tree and revokes them by branch. This record decides what a permission *is*: a Cedar policy.

## Decision

1. **Every realm policy is a Cedar policy.** That covers:
   - realm-wide rules;
   - per-object grants;
   - rules for principals from external federations ([0017](0017-openid-federation-membership.md));
   - the rules behind POSIX permissions ([0012](0012-posix-compatibility-layer.md)).
2. **Policies live in the authorization tree** ([0016](0016-authorization-sparse-merkle-tree.md), rule 1).
   - **Grants** are template-linked policies: a template (a fixed set of actions) linked to one principal and one resource. They sit at grant leaves under the object's branch.
   - **Realm-wide policies** (static policies and templates) sit under a reserved realm-policy branch.
   - The signed root therefore commits to every policy in force.
3. **Entities come from trusted sources.**
   - **Principals'** attributes and group memberships come from the principal tree alone. The realm registry still holds principals ([0002](0002-capability-security-model.md), rule 4), but a decision point reads what it needs about them only from its node's replica of the tree ([0019](0019-authzen-decision-protocol.md), rule 5).
   - **Resources**, with their attributes and parent (such as the containing directory), come from the object's manager.
   - **Context** comes from verified token claims ([0015](0015-jwt-tokens-and-oidc-identity.md)), including issuer and assurance, together with the calling channel. C59 adds the federation topology and the trust marks, since no verified token brings them before then. The tree's epoch isn't in it: the decision point checks that before it asks Cedar, and no policy reads it ([0085](0085-cedar-schemas-and-the-authzen-profile.md), rule 7, proposed).
4. **The schema comes from the IDL.** The IDL compiler ([0013](0013-abnf-for-protocols-and-calls.md)) emits a Cedar schema fragment for each interface major ([0014](0014-versioned-object-apis.md)), from its newest minor. Minors only add, and one fragment for each minor would declare the same actions twice:
   - each method becomes a Cedar action;
   - the action groups declared in the IDL (such as read, write or administer) become Cedar action groups;
   - object types become entity types.

   Policies are validated against the schema before they are written; a policy that names an unknown action or attribute is rejected.
5. **The engine runs in user space.** The Rust Cedar engine runs inside policy decision points ([0019](0019-authzen-decision-protocol.md)), never in the kernel ([0002](0002-capability-security-model.md)). Until the first decision point starts, authority comes only from the capabilities the root server hands out at boot. Cedar skips a policy whose evaluation errors, a `forbid` included. So a decision point denies whenever Cedar reports an error in a realm-wide policy ([0085](0085-cedar-schemas-and-the-authzen-profile.md), rule 13, proposed). An error in a grant leaves out that grant alone, since a grant can only permit ([0092](0092-the-node-pdp-and-the-policy-service.md), rule 5, proposed).
6. **Revocation still works by branch.** Removing a branch removes its `permit`s. Where a denial must override every other permit — an emergency lock-out, say — the realm adds a `forbid` policy or revokes the principal in the principal tree.
7. **Policy changes are checked before they're written.** The realm's policy service validates each change against the schema. It also refuses changes that break realm invariants. [0092](0092-the-node-pdp-and-the-policy-service.md), rule 8 lists them. External principals are held back by a `forbid` that ships with ASPIS, and can do nothing before C59 says what.

## Consequences

- One readable, analysable language covers every permission in the system, from file access to federation rules.
- Directory-inherited access, group membership and assurance-based rules come from Cedar's entity model rather than from code inside each manager.
- **IDL-derived schema.** Interface versions now carry policy schema, so a new major version needs its policies reviewed.
- **Fixed action sets.** Templates can't take an action slot, so each grant template fixes its own set of actions.
- **Group memberships must be recorded in the principal tree,** not only in the registry (rule 3). How the registry's changes reach the tree is part of the tree's write path, which is still to be designed.
- **Decisions keep working during a partition.** Everything a decision point needs about a principal is in its node's replica ([0019](0019-authzen-decision-protocol.md), rule 3).
- **Std dependency.** The Cedar engine depends on Rust's standard library, `std`. ASPIS has no full `std` port yet ([0012](0012-posix-compatibility-layer.md), rule 9). It has a small `std` for the policy decision point and the policy service alone, with which Cedar runs on ASPIS ([0090](0090-a-small-std-for-the-policy-engine.md), proposed).
- **No rule of a realm can stop its administrators at the policy service** ([0092](0092-the-node-pdp-and-the-policy-service.md), rule 11). Suspending or revoking the person does.

## References

- [Policy and decisions design note](../design/policy-and-decisions.md)
