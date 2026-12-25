<!-- SPDX-FileCopyrightText: 2026 Nicole Roy -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# 0019. AuthZEN for requesting and receiving authorization decisions

- **Status:** Accepted
- **Date:** 2026-11-24, updated 2026-12-25

## Context

The brief says ASPIS uses the AuthZEN wire protocol to request and receive authorization decisions.

The OpenID AuthZEN **Authorization API 1.0** became an OpenID Final Specification in January 2026. It defines:

- **Information model:** a subject, an action, a resource and a context. Subjects and resources each have a type, an id and optional properties; an action has a name.
- **Evaluation APIs:** single access evaluation, and batch evaluation with `execute_all`, `deny_on_first_deny` or `permit_on_first_permit` semantics.
- **Search APIs:** subject, resource and action search, with pagination.
- **Metadata:** published at `/.well-known/authzen-configuration`.
- **HTTPS binding:** HTTPS with I-JSON is the binding every compliant policy decision point (PDP) must implement, and the spec allows other bindings as profiles.
- **Left open:** how the policy enforcement point (PEP) authenticates, how far PEP-supplied attributes are trusted, and the format of reasons and obligations in a decision's context.

See the [design note](../design/policy-and-decisions.md).

## Decision

1. **AuthZEN carries every authorization decision in ASPIS.**
   - Object managers act as policy enforcement points and request decisions from PDPs running Cedar ([0018](0018-cedar-policy-language.md)).
   - A bind ([0014](0014-versioned-object-apis.md)) that needs several methods is checked with one batch evaluation, or with several when it has more questions than one batch holds ([0072](0072-the-bind-interface-and-bootstrap-binding.md), rule 3).
2. **Two bindings, same messages.**
   - **ASPIS RPC binding.** This is a profile, which the spec allows. The AuthZEN JSON messages travel unchanged over ASPIS IPC and RPC. The interface is defined in the IDL with its ABNF, and JSON's own grammar is ABNF (RFC 8259), so the messages fit [0013](0013-abnf-for-protocols-and-calls.md).
   - **HTTPS binding.** This is for enforcement points outside ASPIS, such as services in joined federations ([0017](0017-openid-federation-membership.md)). The realm publishes signed AuthZEN metadata.
3. **Every node runs a PDP.**
   - It evaluates against the node's replica of the authorization tree ([0016](0016-authorization-sparse-merkle-tree.md)), so decisions are local and keep working during a partition, within 0016's staleness bound.
   - Managers reach it over local IPC.
   - The realm also runs an HTTPS PDP endpoint for external enforcement points.
4. **Mapping to AuthZEN fields.** The string forms are defined in ABNF ([0013](0013-abnf-for-protocols-and-calls.md)).
   - The subject is a principal, identified by its object ID.
   - The resource is an object, identified by its ID and typed by its object type.
   - The action name is the interface, major version and method.
   - The context carries verified token claims, the calling channel, and the oldest tree epoch the caller accepts ([0085](0085-cedar-schemas-and-the-authzen-profile.md), rule 7, proposed).
5. **Attribute trust (ASPIS profile).** AuthZEN lets enforcement points supply properties without verification. In ASPIS:
   - the PDP resolves principal attributes and group memberships itself, from the principal tree;
   - an enforcement point may supply properties only for objects it manages, and the PDP checks that it does. The role in its bind grant names the object types that it manages. Two managers of one type can't be told apart ([0092](0092-the-node-pdp-and-the-policy-service.md), rule 3, proposed).
6. **Authentication.**
   - Local requests need a kernel capability to the node's PDP.
   - Remote requests travel on the post-quantum channel ([0003](0003-hybrid-post-quantum-cryptography.md)), through a session with the PDP. The enforcement point presents its workload token once, when it binds to the PDP, and its requests carry none ([0015](0015-jwt-tokens-and-oidc-identity.md), rule 1).
   - Requests over HTTPS use OAuth, as AuthZEN recommends.
7. **Decision context (ASPIS profile).** A decision's context has one ASPIS member, `aspis`. It carries:
   - `policies`: the policies that determined it, as authorization-tree keys taken from Cedar's diagnostics. If several grants permit, it names one ([0092](0092-the-node-pdp-and-the-policy-service.md), rule 7, proposed);
   - `depends`: the keys of everything else in the tree that it relied on: every record the PDP read for it, such as the principal, its groups, any other principal or group that the object's attributes or the context name, and the grants above a grant that was passed on;
   - `epoch`: the epoch it was evaluated at;
   - `expires`: on a permit, when the first thing it relied on expires, if anything does;
   - `step_up`: on a denial, step-up hints such as `acr_values`.

   An enforcement point rejects a permit whose context it doesn't understand, as the spec allows. Decisions sent across nodes are signed with the node's key.
8. **Revocation tracking.**
   - Managers tag each session and capability with `policies` and `depends` from the decision (rule 7), not with grant keys named in tokens. When a new root revokes any of those branches, the session ends. If all that it revokes of them is principals whom an attribute of the object names, such as its owner, and none of them is the session's subject or the node that it comes from, the manager asks for a new decision instead, and ends the session on a no, or if no answer comes in time (the project owner's decision of 2026-12-24, but for the end without an answer, which is Claude's default). When it changes one of them in another way, or changes any realm-wide policy, the manager asks for a new decision ([0016](0016-authorization-sparse-merkle-tree.md), rule 6). It also asks when the permit's `expires` comes.
   - A manager makes no session from a permit older than the newest root it has applied. It asks again ([0085](0085-cedar-schemas-and-the-authzen-profile.md), rule 8, proposed).
   - Token scopes are an upper bound, enforced by a realm-wide Cedar `forbid` rule: no decision ever exceeds the token's scopes ([0015](0015-jwt-tokens-and-oidc-identity.md), rule 3).
9. **Search.** Subject and action search come first, because they can be answered from an object's branch. Resource search follows once a per-principal index exists.

## Consequences

- **Standards compatibility.** Every decision in the system uses a standard protocol, and the same PDP can serve external enforcement points.
- **JSON parsing.** Parsing JSON adds cost to each decision. That's acceptable because decisions happen at bind time, not on every call ([0015](0015-jwt-tokens-and-oidc-identity.md)).
- **An ASPIS profile.** ASPIS needs its own AuthZEN profile covering the RPC binding, attribute trust, context keys and type and action naming. [0085](0085-cedar-schemas-and-the-authzen-profile.md) (proposed), rules 6 to 11, is that profile. It is published in this repository, so other implementations can interoperate.
- **New forbid policies.** A newly added `forbid` doesn't appear as a revoked branch. Managers must re-evaluate the sessions it could affect when a new root touches the relevant branches.

## References

- [Policy and decisions design note](../design/policy-and-decisions.md)
- [AuthZEN Authorization API 1.0](https://openid.net/specs/authorization-api-1_0.html)
