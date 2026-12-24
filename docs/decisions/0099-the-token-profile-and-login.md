<!-- SPDX-FileCopyrightText: 2026 Nicole Roy -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# 0099. The token profile and login

- **Status:** Proposed
- **Date:** 2026-12-24

## Context

[0015](0015-jwt-tokens-and-oidc-identity.md) makes signed tokens the portable form of authority, and [0022](0022-spiffe-and-wimse-workload-identity.md) gives programs tokens of the WIMSE form. Both leave the profile open: which claims a token has, how long it lives, whom it is for, and how a person's token travels with the proof that the sender holds a key. The [design backlog](../design/design-backlog.md#m5-two-nodes-one-realm) asks this in D85 and D86, and the call-language specification in [L10](../design/call-language.md#l10-scope-semantics) and [L13](../design/call-language.md#l13-token-rejected-reasons). C37 builds the answer.

**Terms.** JSON is the JavaScript Object Notation. A JWT is a JSON Web Token, a signed set of statements (claims) in JSON. JOSE is the family of standards around it (JSON Object Signing and Encryption): a JWS is a signed object (JSON Web Signature), a JWK a key (JSON Web Key), and AKP the kind of key that carries its algorithm's name (Algorithm Key Pair, RFC 9964). WIMSE is the IETF's working group on Workload Identity in Multi System Environments. An **access token** says which person this is, for a few minutes. A **WIT** (Workload Identity Token) says which program this is, and which key it holds. A **WPT** (Workload Proof Token), here **a proof**, is signed with that key, for one bind. The **provider** is the realm's OpenID Provider and authorization server. The **PDP** is the policy decision point.

**It says of each rule whether it is built.** What is built is a library on the host, `crates/token` (`aspis-token`), with `grammars/token.abnf`. No program issues a token yet, and none asks for one. Issuing is C38's, and the managers' check at a bind C39's.

**How a person logs in isn't in this record yet.** It is added before the record is put to the project owner: names and passphrases, codes for new people, waits after wrong tries, and where the provider's key is.

Claude drafted this record, and **every choice in it is Claude's default.** None is the project owner's decision.

What was read, on 2026-12-24:

- **The WIMSE drafts of the time:** [identifier -04](https://datatracker.ietf.org/doc/draft-ietf-wimse-identifier/04/) (2026-10-23), [credentials -03](https://datatracker.ietf.org/doc/draft-ietf-wimse-workload-creds/03/) (2026-10-30) and [proof token -02](https://datatracker.ietf.org/doc/draft-ietf-wimse-wpt/02/) (2026-08-27). All three are drafts.
- **No JOSE name covers the realm's algorithm.** The registry of the Internet Assigned Numbers Authority (IANA) has ML-DSA-44, -65 and -87, and no composite. The draft for composites, [-07](https://datatracker.ietf.org/doc/draft-ietf-jose-pq-composite-sigs/07/) (2026-11-23), has five pairs, all with ECDSA or Ed25519. So the private name of 0015, rule 3 stays.
- **RFC 8725, the best current practice for JWTs, is about to be replaced.** Its successor, [draft-ietf-oauth-rfc8725bis-10](https://datatracker.ietf.org/doc/draft-ietf-oauth-rfc8725bis/10/) (2026-08-21), waits for the RFC Editor. What it asks beyond RFC 8725, such as the exact comparison of `alg`, is done here. The RFC is cited until the successor is one.

## Decision

1. **One library writes, reads and checks tokens.** *Built.*
   - It is `aspis-token`: `no_std` with a heap, without `unsafe` code of its own. All cryptography is `aspis-crypto`'s ([0069](0069-cryptography-libraries.md), rule 2).
   - It has no clock, draws no random number and calls nobody. The caller gives the time, 16 random octets for each token, and the realm's keys.
   - A signature is made elsewhere, by the key service ([0086](0086-key-records-and-the-key-service.md), proposed). The library gives the SHA-512 digest to sign, takes the signature, verifies it, and reads its own token back before it hands it out. So it writes nothing that it would refuse.

2. **One token has one text.** *Built.*
   - The form is JWS Compact Serialization (RFC 7515): header, claims and signature, each in base64url without padding, with a dot between them. The unused bits of a last character are zero.
   - **Header and claims are JSON with a fixed set of members in a fixed order**, that of their names' octets, without whitespace and without escapes. No value needs an escape, since each comes from an alphabet without quotation marks, backslashes or control characters.
   - So a reader compares and never interprets. The same rule refuses a name that comes twice, another order, an unknown member, a critical extension (`crit`), and a key or a key's address in the header (`jwk`, `jku`, `x5c`, `x5u`).
   - `grammars/token.abnf` is the definition. The grammar and the reader accept the same texts.
   - **The price:** a new claim is a new form. All who check must know it before the first one writes it.

3. **The header.** *Built.*

   | | Access token | WIT | Proof |
   |---|---|---|---|
   | `alg` | `urn:oid:1.3.6.1.5.5.7.6.41` | The same | The same |
   | `kid` | The realm's key | The realm's key | None: the key is the WIT's |
   | `typ` | `at+jwt` (RFC 9068) | `wit+jwt` | `wpt+jwt` |

   - `alg` and `typ` are compared as exact strings. Nothing else is accepted, and `none` isn't either.
   - **`kid` is the key's thumbprint** (RFC 7638): SHA-256 of the JWK `{"alg":…,"kty":"AKP","pub":…}` in just that text, in base64url, 43 characters. RFC 9964, section 6 names the three members and their order. So nobody has to say which key has which name.
   - The composite's context string is empty (0015, rule 3). The realm's other signatures have contexts of their own, or cover octets that no token begins with, as certificates do. The provider's key has no other purpose ([0086](0086-key-records-and-the-key-service.md), rule 7, proposed).

4. **The claims.** *Built.*

   | Claim | Access token | WIT | Proof |
   |---|---|---|---|
   | `acr` | How the person proved who they are (rule 5) | – | – |
   | `aud` | `spiffe://<realm-domain>` | – | What is bound (rule 6) |
   | `auth_time` | When that was | – | – |
   | `client_id` | The program's object ID | – | – |
   | `cnf` | `{"jkt":…}`, the thumbprint of the program's key (RFC 9449, section 6.1) | `{"jwk":{…}}`, the key itself | – |
   | `exp` | End | End | End |
   | `iat`, `nbf` | Issued, and start | The same | – |
   | `iss` | `https://<realm-domain>` | The same | – |
   | `jti` | 16 random octets | The same | The same |
   | `oth` | – | – | `{"access_token":…}`, exactly when there is an access token |
   | `scope` | 1 to 64 scopes, together at most 4,096 octets | – | – |
   | `sub` | The person's object ID | The program's identity URI | – |
   | `wth` | – | – | The WIT's hash |

   - Every claim in a column is there, except `oth`.
   - A date is a number of seconds since 1970 without a fraction, an exponent or a leading zero, from 0 to 2^63 - 1. It is read in 64 bits, and no sum of dates overflows.
   - `wth` and `oth` hold SHA-256 of the other token's exact text, in base64url.

5. **Who is named.** *Built.*
   - **An access token's audience is the realm**, by the URI of [0022](0022-spiffe-and-wimse-workload-identity.md), rule 3. So one token serves many binds, and the proof says for which one it is shown.
   - `sub` and `client_id` are minted IDs of class `principal`, and so is the ID in a WIT's identity. A group, a node or a well-known ID is refused. An access token whose `sub` is its `client_id` is refused too: it is about a person, and a program that acts for itself shows its WIT alone.
   - **A node has no WIT yet.** Nodes prove themselves with certificates. 0015, rule 2 lets a node have one, which would be a change here.
   - **`acr` comes from one closed table.** It has one row, `passphrase`. OpenID Connect Core 1.0, section 2 says that the value should be a URI or a name registered by RFC 6711. This one is neither. The project has no space of URIs of its own yet, and a token never leaves the realm. The nearest registered name, `https://refeds.org/profile/sfa` for one factor, also promises how a secret is given out and replaced, which can't be said before the login is built. Whoever writes tokens for others translates.

6. **What a proof is for.** *Built.*
   - Its audience is `<object ID>/<interface ID>/<major>.<minor>`, with both IDs in their text form ([0070](0070-the-object-id-format.md), rule 2) and the minimum minor of the bind. A bind carries the interface's ID and not its name, so a manager compares what it was sent.
   - The second ID is of class `interface`. So nobody can mix the two up.
   - A bind that names no object can't be made with tokens.
   - **A proof is for one use.** The library gives back its `jti` and says until when to remember it. The manager refuses the same `jti` from the same key within that time. The library itself remembers nothing.

7. **Lifetimes.** *Built.* They are one table.

   | | At most |
   |---|---|
   | Access token | 600 seconds from `iat` to `exp` |
   | WIT | 3,600 seconds from `iat` to `exp` |
   | Proof | 60 seconds from now to `exp` |

   - **The leeway is the uncertainty of the clock, held to 5 to 60 seconds** ([0088](0088-time-on-a-node-and-between-nodes.md), rule 7, proposed). Past 60 seconds there is no date to check with.
   - A token holds from `nbf` minus the leeway until just before `exp` plus the leeway.
   - `iat` isn't after `nbf`, `nbf` is before `exp`, and `auth_time` isn't after `iat`. A token that lives longer than the table says is refused, however well it is signed.
   - A proof whose end is further away than 60 seconds and the leeway is refused. So a manager remembers a `jti` for 180 seconds at most.
   - **Without a date nothing is checked, and the check fails.**

8. **What must agree.** *Built.* A proof is accepted only beside the tokens that it was made for.
   - All three are of one realm.
   - The WIT's key signed the proof, and its thumbprint is the access token's `cnf`.
   - The access token's `client_id` is the ID in the WIT's identity.
   - `wth` is the hash of the WIT that was shown. `oth` is that of the access token. An access token that `oth` doesn't cover is refused, and so is an `oth` without an access token.
   - A WIT's key is none of the realm's token keys.
   - **A WIT alone** names the program as the principal, and has no scopes. The ceiling of [0085](0085-cedar-schemas-and-the-authzen-profile.md), rule 9, proposed, then denies everything. That is the safe side. It is asked again when programs bind for themselves (C49).

9. **The order of the checks, and what a hostile token costs.** *Built.*
   - The order is: a date; the length; the form, with `alg` and `typ`; the key's name; the issuer; the audience; the IDs; the dates; the hashes; **and the signature last.** A holder's key is decoded after the signature over it held.
   - **There is at most one signature check for each token.** `kid` picks one of at most 4 keys of the realm. Keys are never tried one after another.
   - A longer text than any token could have is refused unread: 11,770 octets for an access token, 10,295 for a WIT and 5,456 for a proof. Those are the grammar's longest texts.
   - The work is linear in the length, and the heap that a check takes is bounded. Tests count both, and signature checks. None measures time.
   - A refusal says which token and why, and nothing of what the token said. Before the signature holds, nobody vouches for its text. Neither the library nor who uses it writes a token to a log, and a proof least of all.

10. **Scopes.**
    - A scope is an action string of [0063](0063-names-and-the-canonical-call-text.md), rule 7: a method, a group (`x/1/@g`) or a whole major (`x/1/*`). *Built.* Their order and repetition mean nothing (RFC 6749, section 3.3).
    - **`x/1/*` covers every method of major 1 of `x`**, those that a later minor adds and those in no group too. A group covers its methods ([0085](0085-cedar-schemas-and-the-authzen-profile.md), rules 5 and 9, proposed). No scope covers more than one major. *Planned:* the PDP works out the names that cover an action, and doesn't count `*` among them yet. Until it does, such a scope covers nothing.

11. **Why a token was refused.** *Built.* `token_rejected` of `aspis.rpc` has five reasons ([L13](../design/call-language.md#l13-token-rejected-reasons)), and the list is enough:

    | Reason | When |
    |---|---|
    | `expired` | One of the three has ended |
    | `wrong_audience` | An access token for another realm, or a proof for another object, interface or version |
    | `unknown_issuer` | Another `iss`, or a key that isn't the realm's |
    | `bad_proof` | Anything else about the proof, and whatever rule 8 asks |
    | `other` | Everything else, a node without a date among it |

12. **A signature identifies nothing.** One message has many valid signatures ([0069](0069-cryptography-libraries.md), rule 4), so one set of claims can have many texts that hold. A hash of a text may serve to find a token that was checked before, since another text is just checked anew. **It may never serve to refuse one:** what was used is known by its `jti` and the key that signed, never by its text.

13. **Where this departs from the drafts.** [0022](0022-spiffe-and-wimse-workload-identity.md), rule 10 pins them, to the revisions named above. ASPIS departs in two points, and both hold only because such tokens never leave the realm:
    - `alg` is a private name, where credentials -03, section 5.1 allows only registered ones (0022, rule 10).
    - **An unknown claim is refused.** Credentials -03, section 5.1.2 and proof token -02, section 2.3 say that a recipient must ignore it. RFC 7519, section 4 lets an application ask for all claims to be understood.

    What a token for somebody outside the realm looks like isn't settled here.

14. **What no token has:** the epoch it was issued at, attached proofs of the authorization tree ([0016](0016-authorization-sparse-merkle-tree.md), rule 5), a number that the manager gave, or a chain of delegation. Token exchange is D90's.

## Consequences

- **A bind with a person's authority carries about 21 KB**: an access token of some 5.8 KB, a WIT of 9.6 KB and a proof of 5.4 KB.
- **A program that binds for a person needs a WIT too**, dm first of all.
- A change of the claims is a change of every manager. That is easy within one realm on one node, and gets harder with every node.
- The managers need the time, the realm's token keys, and a place to remember `jti`s.
- **Records and notes that change if this one is accepted:** 0015, whose Consequences say that the profile is still to be specified; 0022, rule 10, which names one departure and no revisions; and 0085, rule 9, which leaves `*` open.

## References

- [0015. Security tokens](0015-jwt-tokens-and-oidc-identity.md); [0022. Workload identity](0022-spiffe-and-wimse-workload-identity.md); [0063. Names](0063-names-and-the-canonical-call-text.md); [0069. Cryptography libraries](0069-cryptography-libraries.md); [0070. The object ID format](0070-the-object-id-format.md); [0072. The bind interface](0072-the-bind-interface-and-bootstrap-binding.md); [0083. The certificate profile](0083-the-certificate-profile-and-its-library.md); [0085. Cedar schemas](0085-cedar-schemas-and-the-authzen-profile.md); [0086. Key records](0086-key-records-and-the-key-service.md); [0088. Time](0088-time-on-a-node-and-between-nodes.md)
- [RFC 7515](https://www.rfc-editor.org/rfc/rfc7515) (JWS); [RFC 7519](https://www.rfc-editor.org/rfc/rfc7519) (JWT); [RFC 7638](https://www.rfc-editor.org/rfc/rfc7638) (thumbprints); [RFC 7800](https://www.rfc-editor.org/rfc/rfc7800) (`cnf`); [RFC 8725](https://www.rfc-editor.org/rfc/rfc8725) (best practice); [RFC 9068](https://www.rfc-editor.org/rfc/rfc9068) (access tokens); [RFC 9449](https://www.rfc-editor.org/rfc/rfc9449) (`jkt`); [RFC 9964](https://www.rfc-editor.org/rfc/rfc9964) (AKP keys); [RFC 10073](https://www.rfc-editor.org/rfc/rfc10073) (the composite)
