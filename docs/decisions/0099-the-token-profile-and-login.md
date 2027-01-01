<!-- SPDX-FileCopyrightText: 2026-2027 Nicole Roy -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# 0099. The token profile and login

- **Status:** Accepted
- **Date:** 2026-12-24, updated 2027-01-01

## Context

[0015](0015-jwt-tokens-and-oidc-identity.md) makes signed tokens the portable form of authority, and [0022](0022-spiffe-and-wimse-workload-identity.md) gives programs tokens of the WIMSE form. Both leave the profile open: which claims a token has, how long it lives, whom it is for, and how a person's token travels with the proof that the sender holds a key. The [design backlog](../design/design-backlog.md#m5-two-nodes-one-realm) asks this in D85 and D86, and the call-language specification in [L10](../design/call-language.md#l10-scope-semantics) and [L13](../design/call-language.md#l13-token-rejected-reasons). C37 builds the answer.

**Terms.** JSON is the JavaScript Object Notation. A JWT is a JSON Web Token, a signed set of statements (claims) in JSON. JOSE is the family of standards around it (JSON Object Signing and Encryption): a JWS is a signed object (JSON Web Signature), a JWK a key (JSON Web Key), and AKP the kind of key that carries its algorithm's name (Algorithm Key Pair, RFC 9964). WIMSE is the IETF's working group on Workload Identity in Multi System Environments. An **access token** says which person this is, for a few minutes. A **WIT** (Workload Identity Token) says which program this is, and which key it holds. A **WPT** (Workload Proof Token), here **a proof**, is signed with that key, for one bind or for one renewal of a session (rule 6). The **provider** is the realm's OpenID Provider and authorization server. The **PDP** is the policy decision point.

**It says of each rule whether it is built.** What is built are four libraries: `crates/token` (`aspis-token`), with `grammars/token.abnf`; `crates/provider` (`aspis-provider`), the provider's logic; `crates/provider-sessions` (`aspis-provider-sessions`), how the provider talks to its clients and servers; and `crates/enforce` (`aspis-enforce`), the managers' check (C39a). The provider's program, `programs/provider`, runs on ASPIS in boot tests, with a test's manager that asks for tokens. The managers' check also runs there in the node manager ([0107](0107-the-node-manager.md)) and in a build of the name service ([0078](0078-the-realm-namespace-and-path-resolution.md), rule 6). No production image has any of them, and no manager there asks for a token. So nobody can log in to a node of their own yet.

**What a manager does with tokens** is in rules 24 to 28: the bind, what ends a session, what makes the manager ask again, and its bounds.

**How a person logs in** is in rules 15 to 23: names and passphrases, codes for new people, waits after wrong tries, where the provider's key is, and who may change people and groups. It answers D89 for a realm with one node, and the passphrase part of D105. **The provider and the login on the screen are built, in test images.** A person can try them with `cargo xtask run --window --login`. Each rule says what is built, and names the step of the plan for a first login that brings the rest:

| Step | What |
|---|---|
| L2 | The provider's logic, on the host. *Built* |
| L3 | The managers' check at a bind, and of each open session. *Built, in test images* |
| L4 | Two new purposes of keys in the key service. *Built, in test images* |
| L6 | The realm ceremony as a program. *Built, in test images* ([0094](0094-the-realm-ceremony-on-one-node.md)) |
| L7 | The provider as a program. *Built, in test images* |
| L8 | The node manager, and the name service's check of rights. *Built, in test images* |
| L9 | The login pad, in the display manager (dm). *Built, in test images* |
| L10 | Users and grants, with the methods for them. The emergency way is a chunk of its own, C88 ([build plan](../design/build-plan.md)) |

Claude drafted this record, and the project owner accepted it on 2026-12-31. **Every choice in it is Claude's default, but for what is marked as the project owner's decision:**

- Nodes get no tokens, and ASPIS departs from the drafts in three points (rules 5 and 13; 2026-12-26).
- How a person logs in (rule 15; four answers of 2026-12-24).
- A crashed program isn't copied while it holds a passphrase (rule 16; 2026-12-31).
- The first beta waits until a person can change their own passphrase (rule 17; 2026-12-31).
- Wrong tries cost time, and never the account (rule 18; 2026-12-31).
- The emergency way (rule 19; 2026-12-22), before the first production release (2026-12-31).
- Each realm chooses how long a login lasts, and an administrator can log in at a locked screen (rule 21; 2026-12-31).
- Tab between the input lines of the login pad (rule 15; 2026-12-31).
- The first login's code as a QR code, for later (rule 17; 2026-12-31).
- The bind of a login without a token, what the end of a program does to a login, and which servers are critical (rule 21; 2026-12-31).
- Refused tries are noted with the person (rule 25; 2026-12-31).
- What becomes of open sessions when somebody else is removed or suspended, and while a manager asks again (rules 26 and 27; 2026-12-24 to 2026-12-26).
- How long a node that is cut off goes on (rule 27; 2026-12-22 and 2026-12-31).
- The 4 sessions of a person at the name service (rule 28; 2026-12-31).

What was read, on 2026-12-24:

- **The WIMSE drafts of the time:** [identifier -04](https://datatracker.ietf.org/doc/draft-ietf-wimse-identifier/04/) (2026-10-23), [credentials -03](https://datatracker.ietf.org/doc/draft-ietf-wimse-workload-creds/03/) (2026-10-30) and [proof token -02](https://datatracker.ietf.org/doc/draft-ietf-wimse-wpt/02/) (2026-08-27). All three are drafts.
- **No JOSE name covers the realm's algorithm.** The registry of the Internet Assigned Numbers Authority (IANA) has ML-DSA-44, -65 and -87, and no composite. The draft for composites, [-07](https://datatracker.ietf.org/doc/draft-ietf-jose-pq-composite-sigs/07/) (2026-11-23), has five pairs, all with ECDSA or Ed25519. So the private name of 0015, rule 3 stays.
- **RFC 8725, the best current practice for JWTs, is about to be replaced.** Its successor, [draft-ietf-oauth-rfc8725bis-10](https://datatracker.ietf.org/doc/draft-ietf-oauth-rfc8725bis/10/) (2026-08-21), waits for the RFC Editor. What it asks beyond RFC 8725, such as the exact comparison of `alg`, is done here. The RFC is cited until the successor is one.

## Decision

1. **One library writes, reads and checks tokens.** *Built.*
   - It is `aspis-token`: `no_std` with a heap, without `unsafe` code of its own. All cryptography is `aspis-crypto`'s ([0069](0069-cryptography-libraries.md), rule 2).
   - It has no clock, draws no random number and calls nobody. The caller gives the time, 16 random octets for each token, and the realm's keys.
   - A signature is made elsewhere, by the key service ([0086](0086-key-records-and-the-key-service.md)). The library gives the SHA-512 digest to sign, takes the signature, verifies it, and reads its own token back before it hands it out. So it writes nothing that it would refuse.

2. **One token has one text.** *Built.*
   - The form is JWS Compact Serialization (RFC 7515): header, claims and signature, each in base64url without padding, with a dot between them. The unused bits of a last character are zero.
   - **Header and claims are JSON with a fixed set of members in a fixed order**, that of their names' octets, without whitespace and without escapes. No value needs an escape, since each comes from an alphabet without quotation marks, backslashes or control characters.
   - So a reader compares and never interprets. The same rule refuses a name that comes twice, another order, an unknown member, a critical extension (`crit`), and a key or a key's address in the header (`jwk`, `jku`, `x5c`, `x5u`).
   - `grammars/token.abnf` is the definition. The grammar and the reader accept the same texts.
   - **The price:** a new claim is a new form. All who check must know it before the first one writes it. The claim `rqh` came with C39a that way, while no program wrote proofs yet.

3. **The header.** *Built.*

   | | Access token | WIT | Proof |
   |---|---|---|---|
   | `alg` | `urn:oid:1.3.6.1.5.5.7.6.41` | The same | The same |
   | `kid` | The realm's key | The realm's key | None: the key is the WIT's |
   | `typ` | `at+jwt` (RFC 9068) | `wit+jwt` | `wpt+jwt` |

   - `alg` and `typ` are compared as exact strings. Nothing else is accepted, and `none` isn't either.
   - **`kid` is the key's thumbprint** (RFC 7638): SHA-256 of the JWK `{"alg":…,"kty":"AKP","pub":…}` in just that text, in base64url, 43 characters. RFC 9964, section 6 names the three members and their order. So nobody has to say which key has which name.
   - The composite's context string is empty (0015, rule 3). The realm's other signatures have contexts of their own, or cover octets that no token begins with, as certificates do. The provider's key has no other purpose ([0086](0086-key-records-and-the-key-service.md), rule 7).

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
   | `rqh` | – | – | The hash of the request (rule 6) |
   | `scope` | 1 to 64 scopes, together at most 4,096 octets | – | – |
   | `sub` | The person's object ID | The program's identity URI | – |
   | `wth` | – | – | The WIT's hash |

   - Every claim in a column is there, except `oth`.
   - A date is a number of seconds since 1970 without a fraction, an exponent or a leading zero, from 0 to 2^63 - 1. It is read in 64 bits, and no sum of dates overflows.
   - `wth` and `oth` hold SHA-256 of the other token's exact text, in base64url. `rqh` holds that of a text which nobody sends (rule 6). The name `rqh`, for "request hash", is ASPIS's own and in no registry.

5. **Who is named.** *Built.*
   - **An access token's audience is the realm**, by the URI of [0022](0022-spiffe-and-wimse-workload-identity.md), rule 3. So one token serves many binds, and the proof says for which one it is shown.
   - `sub` and `client_id` are minted IDs of class `principal`, and so is the ID in a WIT's identity. A group, a node or a well-known ID is refused. An access token whose `sub` is its `client_id` is refused too: it is about a person, and a program that acts for itself shows its WIT alone.
   - **A node gets no WIT.** Nodes prove themselves with certificates ([0020](0020-realm-certificate-authority.md)). [0015](0015-jwt-tokens-and-oidc-identity.md), rule 2 says so too (the project owner, 2026-12-26). A node that needs a WIT later is a change of both records, and of one check in the library.
   - **`acr` comes from one closed table.** It has one row, `passphrase`. OpenID Connect Core 1.0, section 2 says that the value should be a URI or a name registered by RFC 6711. This one is neither. The project has no space of URIs of its own yet, and a token never leaves the realm. The nearest registered name, `https://refeds.org/profile/sfa` for one factor, also promises how a secret is given out and replaced, which can't be said before the login is built. Whoever writes tokens for others translates.

6. **What a proof is for.** *Built.*
   - Its audience is `<object ID>/<interface ID>/<major>.<minor>`, with both IDs in their text form ([0070](0070-the-object-id-format.md), rule 2) and the minimum minor of the bind. A bind carries the interface's ID and not its name, so a manager compares what it was sent.
   - The second ID is of class `interface`. So nobody can mix the two up.
   - **It covers the rest of the request too, by the claim `rqh`:** the SHA-256 of a short text. Whoever makes the proof writes that text from what it sends, and the manager from what it got. Its form is `proof-request` in `grammars/token.abnf`. It has:
     - what the proof is for: `bind`, or `renew` with the number of the session. So neither can be used as the other;
     - the manager's word, below;
     - of a bind the action groups, just as they are sent and in their order, or `*` if they are left out, which asks for every method;
     - of a bind the label.
   - So whoever passes a bind on can change none of it. The groups are what matters: with them left out, a program that asked for the reading methods alone would get a session with every method.
   - **A bind with tokens is of an object that has an ID,** and the program must know it, since it signs it. [0072](0072-the-bind-interface-and-bootstrap-binding.md), rule 1 lets a bind leave the object out in two cases:
     - The bind capability names one object. The bind may still leave it out, and the manager compares the proof with the object that the capability names.
     - The manager presents no object by ID, as the drivers and each volume's storage server don't. **Such a manager can't take tokens.** Its clients hold grants, as those below the bootstrap line do. A manager that is to take tokens has to present an object with an ID.
   - **A proof is for one use.** The library gives back its `jti` and says until when to remember it (rule 7). The manager refuses the same `jti` from the same key within that time.
   - **What a manager has forgotten it refuses for good.** A date may step back ([0088](0088-time-on-a-node-and-between-nodes.md), rule 2), a little by itself, and by any amount when a person corrects it. A proof that had ended would then hold again. So a manager keeps one more date: the latest until which any proof that it forgot was to be remembered. The library asks for it at each check (`Forgotten`), and refuses a proof that was to be remembered no longer than that, whatever the date is now.
   - **A manager that starts remembers nothing, so it draws a word:** 16 random octets, new at each start. Anybody who holds a capability to bind can ask for it (rule 24), and a proof is made for one word. So no proof from before the start is taken, and **new ones are taken at once.**
     - The word is no secret and gives no right. It doesn't take the place of the memory: within one word that alone refuses a second use.
     - A proof with an old word gets `bad_proof`. The client then asks for the word again, and tries once more if it is another one.
     - *Weighed and left out:* a memory on the disk, which would be a write for each bind; a wait after each start, which was 65 to 120 seconds in the first draft of this rule; and a number for each bind, which a manager would have to keep for each caller that never comes back.
   - **After a large step back the same rule would stop new proofs too,** until the date is nearly where it was. Up to about two minutes, no program notices. After a larger step the manager draws a new word and begins with an empty memory, as at its start, so nobody waits.
     - Only a date brings that about, never many proofs. When the memory is full, further proofs are refused, with `resource_limit`, and none is forgotten to make room (rule 28).
     - Such a correction needs new token keys in any case. The tokens that were issued under the wrong date hold again when that date comes. With new token keys, and the old ones out of the tree at once, all of them are refused.
     - **The provider changes its key once the date has gone back by more than two minutes,** whoever caused it. *Built, in test images.* It compares each date with the highest one so far and with the running count. That count may run 100 millionths too fast, and nobody corrects it as the date is corrected, so the provider allows for as much. **If an administrator confirms a time and lets the date go back** (`go_back`, rule 20), **the key goes however small the step is,** since the provider has to decide before it knows what the time service will do. It first stores a mark, and from then on it signs nothing. Then it has the key service replace the key ([0086](0086-key-records-and-the-key-service.md), rule 7). One set puts the new public key into the old one's slot of the tree, so the old one is gone in the same epoch. Then the mark goes. Until then nobody gets a token, for seconds if the key service has a spare key, and for minutes if it has to make one. After a crash the mark says what is left to do. Without a mark no new key ever gets into the tree.
     - *What it can't notice:* a step back while the provider isn't running, to a date after the last login's; and one right before a crash, if the mark wasn't stored yet. The tokens of that time hold for their ten minutes once more.

7. **Lifetimes.** *Built.* They are one table.

   | | At most |
   |---|---|
   | Access token | 600 seconds from `iat` to `exp` |
   | WIT | 3,600 seconds from `iat` to `exp` |
   | Proof | 60 seconds from now to `exp` |

   - **The leeway is the uncertainty of the clock, held to 5 to 60 seconds** ([0088](0088-time-on-a-node-and-between-nodes.md), rule 7). Past 60 seconds there is no date to check with.
   - A token holds from `nbf` minus the leeway until just before `exp` plus the leeway.
   - `iat` isn't after `nbf`, `nbf` is before `exp`, and `auth_time` isn't after `iat`. A token that lives longer than the table says is refused, however well it is signed.
   - A proof whose end is further away than 60 seconds and the leeway is refused. So a manager remembers a `jti` for 180 seconds at most: until its end and 60 seconds more, whatever the leeway is.
   - **Without a date nothing is checked, and the check fails.**

8. **What must agree.** *Built.* A proof is accepted only beside the tokens that it was made for.
   - All three are of one realm.
   - The WIT's key signed the proof, and its thumbprint is the access token's `cnf`.
   - The access token's `client_id` is the ID in the WIT's identity.
   - `wth` is the hash of the WIT that was shown. `oth` is that of the access token. An access token that `oth` doesn't cover is refused, and so is an `oth` without an access token.
   - `rqh` is the hash of the request that the manager got, with the word that it has now.
   - A WIT's key is none of the realm's token keys.
   - **A WIT alone** names the program as the principal, and has no scopes. The ceiling of [0085](0085-cedar-schemas-and-the-authzen-profile.md), rule 9, then denies everything. That is the safe side, and the managers' check follows it: such a bind is asked about as the program's own, without a token's scopes, and under the policies that ship the answer is no. It is asked again when programs bind for themselves (C49).

9. **The order of the checks, and what a hostile token costs.** *Built.*
   - The order is: a date; the length; the form, with `alg` and `typ`; the key's name; the issuer; the audience; the IDs; the dates; the hashes, with that of the request; **and the signature last.** So a wrong word costs no signature check. A holder's key is decoded after the signature over it held.
   - **There is at most one signature check for each token.** `kid` picks one of at most 4 keys of the realm. Keys are never tried one after another.
   - A longer text than any token could have is refused unread: 11,770 octets for an access token, 10,295 for a WIT and 5,526 for a proof. Those are the grammar's longest texts.
   - The work is linear in the length, and the heap that a check takes is bounded. Tests count both, and signature checks. None measures time. **What each count sees:** all signature checks, since one function makes them, and the real algorithm's are counted too; all of the heap; but of the work only what the library's loops say they look at. A new loop that says nothing isn't seen, so who adds one adds its count.
   - A refusal says which token and why, and nothing of what the token said. Before the signature holds, nobody vouches for its text. Neither the library nor who uses it writes a token to a log, and a proof least of all.

10. **Scopes.** *Built.*
    - A scope is an action string of [0063](0063-names-and-the-canonical-call-text.md), rule 7: a method, a group (`x/1/@g`) or a whole major (`x/1/*`). Their order and repetition mean nothing (RFC 6749, section 3.3).
    - **`x/1/*` covers every method of major 1 of `x`**, those that a later minor adds and those in no group too. A group covers its methods ([0085](0085-cedar-schemas-and-the-authzen-profile.md), rules 5 and 9). No scope covers more than one major. The PDP works out the names that cover an action, and `x/1/*` is one of them.
    - **An access token without the scope `aspis.catalog/1/discover` is good for no bind.** A manager asks first whether the person may know of the object ([0072](0072-the-bind-interface-and-bootstrap-binding.md), rule 3), and the token's scopes hold for that question too. So a login has to ask for this scope beside the others. `renew` of `aspis.login/1` refuses with `bad_scopes` if no scope covers it, and adds none by itself: a token never says more than was asked for. `aspis.catalog/1/*` covers it too.

11. **Why a token was refused.** *Built.* `token_rejected` of `aspis.rpc` has five reasons ([L13](../design/call-language.md#l13-token-rejected-reasons)), and the list is enough:

    | Reason | When |
    |---|---|
    | `expired` | One of the three has ended, or the proof ends so early that the manager may have forgotten it (rule 6) |
    | `wrong_audience` | An access token for another realm, or a proof for another object, interface or version |
    | `unknown_issuer` | Another `iss`, or a key that isn't the realm's, or a realm that has no token key |
    | `bad_proof` | Anything else about the proof, and a proof, a WIT and an access token that don't go together: the key, the program, `wth` or `oth`. Also a proof for another request or an old word, and one that was used |
    | `other` | Everything else: a node without a date, and a WIT that holds one of the realm's token keys. A new proof doesn't help |

12. **A signature identifies nothing.** One message has many valid signatures ([0069](0069-cryptography-libraries.md), rule 4), so one set of claims can have many texts that hold. A hash of a text may serve to find a token that was checked before, since another text is just checked anew. The managers' check does that (rule 28). **It may never serve to refuse one:** what was used is known by its `jti` and the key that signed, never by its text.

13. **Where this departs from the drafts.** [0022](0022-spiffe-and-wimse-workload-identity.md), rule 10 pins them, to the revisions named above. ASPIS departs in three points, which the project owner agreed to on 2026-12-26. All of them hold only because such tokens never leave the realm or an ASPIS-native federation, in which everybody runs this library. Today no checker takes a token of another realm (rule 5):
    - `alg` is a private name, where credentials -03, section 5.1 allows only registered ones (0022, rule 10).
    - **An unknown claim is refused.** Credentials -03, section 5.1.2 and proof token -02, section 2.3 say that a recipient must ignore it. RFC 7519, section 4 lets an application ask for all claims to be understood.
    - **`typ` is one exact string.** Credentials -03, section 5.1.3 and proof token -02, section 2 ask that it conveys the media type `wit+jwt` or `wpt+jwt`, and `application/wit+jwt` conveys that too (RFC 7515, section 4.1.9). ASPIS refuses the long form.

    **Of RFC 9068,** whose `typ` the access token has, two things aren't taken: the long form `application/at+jwt`, which its section 4 has a recipient accept, and RS256, which its section 2.1 has everybody support.

    What a token for somebody outside the realm looks like isn't settled here.

14. **What no token has:** the epoch it was issued at, attached proofs of the authorization tree ([0016](0016-authorization-sparse-merkle-tree.md), rule 5), or a chain of delegation. Token exchange is D90's. An access token and a WIT have no number that a manager gave. A proof depends on two: the manager's word and, for a renewal, the session's number. Both are in the text behind `rqh`, and neither stands in the proof by itself.

15. **A person logs in with a name and a passphrase.** *Built, in test images: the provider (L2, L7), and the pad with dm (L9).*
    - **The project owner's answers, of 2026-12-24:**
      1. The first login is a name and a passphrase. Security keys and smart cards come later.
      2. There are two passphrases: one for the disk at each start, one for the person. Since 2026-12-30 a machine may keep the disk's in its own settings, and then nobody is asked for that one ([0097](0097-a-nodes-keys-and-disk-are-sealed-under-a-passphrase.md), Context). *That isn't built.*
      3. The first realms are for trying out, and may be erased later. The login pad says so.
      4. F12 is the attention key. It leads to the real login pad, is pressed before a passphrase is typed, and no program ever sees it.
    - The rest of this record is about how that is done. The key's way through the input and the display is another record's.
    - **Tokens are used from the first login on.** The provider checks the passphrase and issues an access token. No service hands out rights in its place, since [0015](0015-jwt-tokens-and-oidc-identity.md), rule 1 allows a bind without a token only below the bootstrap line, and to the provider's login interface (rule 21).
    - **The calls are `aspis.login/1`** (`0x0236`, unpublished): `log_in`, `first_passphrase` with a code, `change_passphrase`, `confirm_time`, `renew` and `renew_program` for tokens, and `log_out`. It is `[local]`, so a passphrase never leaves the node. No pad and no command reaches `change_passphrase` yet (rule 17).
    - **A person's name has the form of a node's friendly name** ([0078](0078-the-realm-namespace-and-path-resolution.md), rule 2): 1 to 63 lowercase letters, digits and inner hyphens. It is in their record in the tree ([0084](0084-the-authorization-trees-format.md), rule 9), and the ceremony asks for the first administrator's. If two people had one name, neither could log in.
    - **The typed name is as secret as the passphrase,** because people type a passphrase into the name's line by mistake. No log line and no error repeats it. **Nor does the log say whether somebody has the name of a wrong try, or how many there were,** since its lines go to the serial line too, and the pad tells nobody (rule 18). A line of up to 128 octets is read, so that such a mistake fails as a wrong name does.
    - **The pad asks for one thing after the other,** in `crates/login` (`aspis-login`), one state machine that draws nothing itself. Two boxes are there from F12 on, `Username:` and `Passphrase:`, and one of them has the keys. Behind a one-time code there are two others, `New passphrase:` and `Once more:`. The next item says how a person gets from one to the other. Escape clears everything. F12 clears everything too, and stops a check: whatever the provider still answers then, a login that it opened is ended, and the screen stays shut. **Only the provider's answer that it opened a login ever opens the screen,** for the person whose screen it is. No failure does. The keys and the words are Claude's defaults, all in `src/texts.rs` and `src/taste.rs`. How the pad looks is dm's, and much of that is the project owner's ([0106](0106-dm-pads-and-keys.md), rule 17, proposed).
    - **A person can move between the two boxes with Tab** (the project owner, 2026-12-31). *Built, in test images.* How is Claude's default:

      | Key | In the first box | In the second box |
      |---|---|---|
      | Tab | Goes to the second, also if the first is empty | Nothing |
      | Shift-Tab | Nothing | Goes to the first |
      | Enter | Goes to the second. An empty name stays where it is, and a new passphrase is checked first | Sends both, if both have something in them. A one-time code leads to the two new boxes |
      | A left click into a box | Goes to that box | The same |
      | Escape | Clears both, and the entry begins again | The same |

      - **Tab doesn't go round from the last box to the first.** Pressed once too often, it would put a passphrase into the name's box, which shows its letters.
      - **Each box keeps what was typed in it,** in the same memory of the pad and for no longer than before: until it is sent, Escape, F12, a lock, or 15 minutes without a key or the mouse. Of a passphrase nobody sees more than marks, wherever the keys go. It would be no safer to empty the box, since that memory had the text a moment ago. The pad says in a line that each box keeps its text.
      - **The last Enter also checks what the first box's Enter checks,** since Tab and a click lead past that. If the other box is empty, nothing is sent, no try is spent, and the pad says so. **Without a name the keys stay at the passphrase,** and the pad says that Shift-Tab leads to the name: after an Enter that came too early, or that a person takes for a refused try, the rest of a passphrase or a second try would otherwise be typed into the box that shows its letters. From `Once more:` the keys go to an empty `New passphrase:`, since both show marks. A new passphrase that is refused, or two that aren't the same, empty both new boxes, and the code stays.
      - **Where the cursor goes says nothing about a name.** Which box has the keys, and what stands below, follows from what was typed alone. The provider is asked at the last Enter and not before.
      - **The lock has one box,** the passphrase's. So Tab and a click do nothing there. Behind a one-time code it has the two new ones, like the login.
      - **A click counts when the left button goes down inside a box,** and not on its label. Letters that reach Display SVG behind the click wait until the click has been dealt with, so they go to the box that it chose ([0103](0103-display-svgs-surfaces-the-focus-and-the-pad.md), rule 11). What is left is before that: the keyboard and the mouse have a driver each, and nothing tells which of two events came first ([0106](0106-dm-pads-and-keys.md), rule 7, proposed). So a letter typed in the same moment as a click can still overtake it and go to the former box, which may be the one that shows it. Keys keep their order, so Tab hasn't that gap. The guide says so.
    - Other kinds of credential fit in later. A stored credential has a kind, the login call has a union of methods, and the token says which one it was (`acr`, rule 5). Which algorithms a security key or a card may use stays open in D105.

16. **What is stored of a passphrase.** *Built, in test images.*
    - The rules for a new one are those of the disk's passphrase ([0097](0097-a-nodes-keys-and-disk-are-sealed-under-a-passphrase.md); `crates/seal/src/phrase.rs`): 15 to 128 printable characters of ASCII, at least 5 different ones, and none from a short list of common ones. 15 is also the least that NIST SP 800-63B-4 asks for a password that stands alone. NIST is the National Institute of Standards and Technology of the United States.
    - **Only a hash is stored:** Argon2id (RFC 9106) with a random salt of 16 octets, 64 MiB of memory, 3 passes and one lane. The costs are stored beside it, within the bounds of the disk's, so that they can grow. A hash that cost less than a new one is replaced at the next good login.
    - A whole login took 65 to 71 ms on the development Mac, outside QEMU. **In QEMU, with the provider's 10% of a core, it takes 4 to 8 seconds,** nearly all of it the hash (Consequences).
    - **The hash is in an object of the provider's, in the encrypted store, and never in the authorization tree.** Every node has a copy of the tree, with its history. A stolen node would give everybody's hash to a guesser. The object is number `0xf005` under the node's authority.
    - **The object** has 545 slots of 512 octets: one for all wrong tries together, 32 for names that nobody has (rule 18), and 512 for people. Slots that belong together are stored in one commit. A person's slot that can't be read stays as it is, and they need a new code.
    - **A slot that can be read again never brings an old passphrase back.** The first slot counts the codes that were made, and each person's row has the number of the code that it was written for. If two slots have one person, the higher number counts, and the other slot is erased. If the numbers are the same, neither counts, and the person needs a new code.
    - **If a call's last commit fails and the slots can't be read either, nobody knows what is stored.** The answer says so (`unfinished`), and never that nothing was changed. The provider serves nobody until it has read everything again.
    - One passphrase is checked at a time, so nobody takes the node's memory by logging in often. The memory is reserved before the try is counted. If there is none, the answer is "not now", whoever asks. On a node the entry has reserved the 64 MiB for itself. The program takes them after its start, a piece at a time between two calls, and keeps them.
    - The passphrase goes from dm to the provider in one call, in a field marked `[sensitive]`, which is never logged. Both clear their buffers. The library keeps no copy: a test looks for what was typed in all memory that it gave back. The program clears each block that is freed, and after each turn its stack and its buffers. The boot test `login-memory` finds nothing of what was typed in the machine's whole memory, while the login is still open. In that test a program stands in for dm. **`login-window-memory` does the same with the real pad,** after a first login, after a lock and after a logout, and looks in the pictures of the screen too. In a second boot dm wipes nothing, and the same search has to find what was typed.
    - **A crashed program isn't copied while it holds a passphrase** that is being typed or checked (the project owner, 2026-12-31; [0098](0098-encrypted-copies-of-crashed-servers.md), rule 1). That is for the provider, dm, Display SVG, the shell and the keyboard's driver. At other times they are copied, encrypted, and such a copy may have the text of windows. *Decided, not built:* no node makes copies yet, and C85 has to design how a program marks that moment, on the safe side.

17. **The first administrator, and everybody after, starts with a code.** *Codes are built, in test images, and the first one is drawn, stored and handed over by the ceremony, also there. In the boot tests of the provider's program it is a fixed one. The pad takes it in the box for the passphrase, and says so in a line below (L9). Not built: a method by which an administrator makes one (L10). A test build of the provider makes one person with a code that everybody knows, if a kernel argument asks for it.*
    - The realm ceremony makes the first administrator's account, and no credential. So it also draws a code of 128 random bits, and hands it over with the recovery key. The provider's library makes the first contents of the provider's object from it, and the ceremony's program stores them before the realm exists ([0094](0094-the-realm-ceremony-on-one-node.md), rule 4). `tools/first-login` has tried such a code on the host, on what a founding left on a disk. It was good once.
    - **A code is written as 32 hexadecimal digits in groups of 4.** It is read in either case, with or without spaces and hyphens.
    - The provider stores a hash of the code with the person's object ID, SHA3-256 over a label and the two. 128 random bits need no slow hash. At the first login the person types name and code, and then a passphrase twice. **The code is used up in the commit that stores the passphrase.**
    - **What is wrong with a code is said only to whoever gives the right one:** that it was used before, or that it has ended. So the hash of a used code is kept until the next one is made. Any other code gets the answer of a wrong passphrase, and counts as one.
    - Whoever has the code first becomes that person.
    - An administrator gets such a code for each person whom they add, or who forgot the passphrase. It ends after 7 days, as an unused approval of a node does ([0095](0095-admission-enrollment-and-the-rpc-ca.md), rule 1), so a node without a date makes none. The first administrator's has no end, or a realm to which nobody logs in for a week would be lost.
    - **A code that is over stays over, also when an administrator puts the node's date back** (rule 20). It is over once the date is past its end, or more than an hour before it was made: then the date was wrong when it was made, and nobody can say when the 7 days end. The provider stores that it is over when somebody comes with it, and looks for such codes by itself.
    - **A new code ends the old passphrase and the person's open sessions at once.** So it is also the answer to a stolen passphrase. Their next login says who made it, and when. Nobody makes a code for themselves: they change the passphrase instead. Rule 23 says for whom no code is made.
    - **A person can change their own passphrase before the first beta,** ASPIS SR β1.0 (the project owner, 2026-12-31; [0101](0101-versions-their-names-and-releases.md), rule 9). The provider's part is built: `change_passphrase`. *Not built:* a place to type it. Whether that is a command or a page of the pad is open (C38a and C46a in the [build plan](../design/build-plan.md)). A realm of the beta has one person. Adding others, with codes for them, comes later (L10).
    - **The first login's code is also to be shown as a QR code** (quick response code, a square pattern that a camera reads), which a node with a camera reads back, so that nobody has to type it. The project owner asked for this on 2026-12-31. *Wanted for later, not built, and no release is named.* Typing stays. It needs the same parts as the codes for joining a realm ([0095](0095-admission-enrollment-and-the-rpc-ca.md), rule 1). Claude proposes the same for the codes that an administrator makes, that the page says that a picture of the code is as good as the code, and that the camera is on only while the pad asks for one.
    - **The code and the recovery key never stand on a disk in the open.** The program that starts the ceremony makes a key pair in memory, for that one run. The ceremony encrypts both to it.

18. **Wrong tries cost time, and never the account.** *Built, in test images. The boot tests end the machine and the provider right after wrong tries, and none is lost.*
    - **Five wrong tries are free. Then each one doubles a wait, from 5 seconds up to 5 minutes.** That leaves at most 288 tries a day.
    - **A try is counted before it is checked.** One commit adds it to the count for the name and to the pad's. Then the passphrase is hashed and compared. If it was right, and a login begins, a second commit takes the try back, and clears what the person is told of. So no crash hides a try whose result somebody saw. A crash between the two commits counts one too many. If the count can't be stored, nothing is checked.
    - Before a wait is over nothing is checked, nothing is stored and nothing counts.
    - **What makes a name wait falls with time alone,** by one for each 5 minutes of running time, for somebody's name and for one that nobody has. A good login takes off its own try and no other. If it cleared the wait, the seconds in the next answer would say that somebody has the name. So the count that the person is told of is a second one, and their login clears that.
    - The counts are on the disk. After a restart the last wait begins again. Waits are measured by the node's running count, not by its date.
    - **A wrong name and a wrong passphrase get the same answer, after the same work.** For a name that nobody has, the provider hashes with a made-up salt. So it does for somebody who has only a code, and for somebody who was removed. A name is compared with everybody's, whether it is found or not.
      - Tests compare the calls, the hashes and the writes. Nobody has measured the time.
      - Three differences are known. If the cost for new passphrases grows, somebody's old hash takes less time than an unknown name's, until they log in again. When an account is made or removed, or gets a new code after its slot couldn't be read, the count of a name that was tried before begins anew. And an unknown name's count begins anew when 32 other unknown names have pushed its row out, which a person's never does.
    - **That an account is suspended is said only to whoever gives the right passphrase.** They get no session.
    - **While a wait runs the pad has no field,** for any name. It shows the seconds, and the field comes when they are over. A line that can be neither a passphrase nor a code isn't sent, so it costs no try.
    - A person's count is in their own record, so nobody can push it out. Names that nobody has share 32 rows, whose oldest goes first. **Such a row holds a keyed hash of what was typed** (HMAC-SHA-256, with a random key of the provider's object), and never the text.
    - **A second count is for the pad as a whole.** 20 wrong tries are free, and then the same waits follow. It falls as a name's does.
    - The next good login says how many wrong tries there were.
    - **A try whose caller has given up opens no login.** The provider looks at the request's deadline again after the hash. If it has passed and the passphrase was right, it takes the try back, leaves the code and the count as they are, and answers `deadline_passed`. Otherwise each such try would take one of the person's 16 sessions for a day (rule 21), and nobody could end it. A wrong try counts all the same.
    - **An account is never locked for good.** NIST SP 800-63B-4 asks that a credential is disabled after at most 100 wrong tries in a row. In a realm with one administrator that would let anybody at the keyboard shut the owner out. This is a departure, on purpose. The project owner agreed to it, and to the waits as they are, on 2026-12-31.

19. **The two passphrases.** *The disk's is built ([0097](0097-a-nodes-keys-and-disk-are-sealed-under-a-passphrase.md)). The person's is built, in test images (L9).*
    - **The disk's belongs to the machine, the login's to a person.** Whoever starts the machine isn't always the one who uses it. The boot stub checks the first and hands it to nobody. The provider checks the second.
    - Nobody compares them, because no program ever has both. The pad says that the disk's is another one, and never asked for there. Whoever chooses a new one is told not to use the disk's.
    - **What two don't protect against:** whoever knows the disk's passphrase and can copy the disk has every key on it, the provider's among them ([0086](0086-key-records-and-the-key-service.md), rule 6; [0087](0087-restores-copies-and-a-nodes-new-authority.md), rule 6). They can become anybody in the realm.
    - **What is forgotten:** for a login passphrase an administrator makes a new code (rule 17), and the person's things stay as they are. If it is the only administrator's, the emergency way needs the root key's file, the recovery key and the founding node together. It isn't built either (C88), and until it is, that realm is over. For the disk's, 0097 holds.
    - **The emergency way has to work before the first production release** (the project owner, 2026-12-31). So does the way back for a realm whose first node lost its disk: a saved copy of the access rules, which the root key's file and its recovery key open (C36; [0094](0094-the-realm-ceremony-on-one-node.md), rule 10). *Neither is built.* That copy has no login passphrases, since the tree has none (rule 16).

20. **A node without a date, and a restored one.** *The provider's part is built, and the locks in the key service, in test images (L4, L7), and so is the pad (L9).*
    - **No date, no token** (rule 7). Public time servers may give one ([0088](0088-time-on-a-node-and-between-nodes.md), rule 11). Where they don't, only a person can confirm the date, and nobody could log in to do it. So the provider checks the passphrase, which needs no date, and opens the session. If the person is an administrator, the pad shows the hardware clock's time and asks. The provider hands the answer to the time service, and then issues tokens. **The policy decision point hears of the date up to 5 seconds later,** since it asks every 5 seconds as long as there is none. Until then a bind with such a token is refused as `no_such_object`, as if the person had no right. *Open:* whether it should say `overloaded` then, so that dm comes again by itself.
    - For that the provider looks up the group `administrators` in the tree by itself. **It is the one decision that it takes without the PDP.** [0088](0088-time-on-a-node-and-between-nodes.md), rule 3, lets the provider confirm a time, and its grant at the time service allows that call alone.
    - Lowering the clock's floor is a second question, and never the same one. It is an argument of its own in the call. The pad asks it only once the provider has said that the date is earlier than one that the node has had, shows both dates, and offers "No" first. Whoever says no types another date.
    - **Whoever isn't an administrator hears why they can't log in,** and gets no pad. **Whoever's screen is locked gets it back without a date, an administrator too.** They logged in once already, and may not know the date. So no unlock asks for it. The pad tells an administrator how to set one: log out and in again.
    - If the time service doesn't say whether it took the time, the answer is `unfinished` too: it may have.
    - **After a restore the provider's key and dm's are locked,** as the realm's others are ([0087](0087-restores-copies-and-a-nodes-new-authority.md), rule 6). The provider asks the key service for that first, and then takes no passphrase and counts no try. The pad says that the node was restored and what to do. If somebody was logged in, it says who, and that the windows stay locked as long as the keys are. Only a session with the root key's file and the recovery key is to unlock them, and nothing at the login pad can. *That session isn't built* ([0087](0087-restores-copies-and-a-nodes-new-authority.md), rule 6).

21. **A login is a session, and nothing of it is on the disk.** *The provider's part is built, in test images. What dm does is built as well, there (L9).*
    - **There is no refresh token.** dm holds a session with the provider, and gets a new access token at half of the old one's life.
    - **The session ends** at log out; when dm's connection to the provider or the provider itself ends; when the account is suspended or removed; at a new code; when the passphrase is changed in another session; and 24 hours after the passphrase was last typed. The provider looks at the tree for each token, before and after it is signed.
    - **Each realm is to choose how long a login lasts** (the project owner, 2026-12-31). It becomes a setting with limits, and 24 hours is its value at the start. *Decided, not built, and no release is named.* Today the 24 hours are a constant. *Open:* the limits, where the setting is kept ([0098](0098-encrypted-copies-of-crashed-servers.md), rule 7), and whether the 15 minutes until the lock, below, become a second setting.
    - A person has at most 16 sessions, and a node 128. A session's number is random, and good only for the program that opened it.
    - **A token never makes a login look younger or lets it last longer:** `auth_time` is rounded down, and an access token ends with its login at the latest.
    - **The scopes are those that dm asks for,** within the bounds of rule 4. They only narrow what the person may do.
    - **The access token and the program's WIT come from two calls,** `renew` and `renew_program`, because the longest two don't fit one answer of 16 KiB.
    - dm locks the screen after 15 minutes without a key or the mouse. Programs go on, and the passphrase opens it again.
    - **An administrator can log in at a locked screen, and that ends the other person's login** (the project owner, 2026-12-31; [0106](0106-dm-pads-and-keys.md), rule 15, proposed). They never see that person's windows, and the log says that it happened. *Decided, not built.* It comes before ASPIS SR 1.0. Until then only the person who locked the screen gets past it.
    - **A logout is to end all programs of that login at once,** by the process manager (C49a), before the first beta (the project owner, 2026-12-31; [0106](0106-dm-pads-and-keys.md), rule 16, proposed). *Decided, not built.*
    - **If the provider dies, dm locks the screen,** since nobody can say any more who is logged in. dm asks it every 10 seconds whether the login still stands, so the screen locks that long after an end at the latest. An administrator's end of a login is seen as soon. The same person's passphrase opens it, with a new session. The same holds if dm can't renew a login in time. Sessions with managers go on until their tokens end. dm renews those that it opened for programs two minutes before, for as long as somebody is logged in.
    - **If dm itself ends, the screen is shut,** also if it was locked: its next run begins with the login, and says that all windows are gone. **If Display SVG ends, the screen is locked.** So no end of a program opens anything. The boot test `login-window-killed` ends each at each point of a login. The project owner agreed on 2026-12-31 to what each of these ends does to a login.
    - **The provider starts again by itself, and is critical for the node** ([0082](0082-supervision-of-system-servers.md), rule 2). **On a node that offers a login the authorization service, the time service and the PDP are critical too,** in production as in the boot tests of a login (the project owner, 2026-12-31, and for the PDP 2026-12-26). It also starts again whenever the storage server does, since it maps that server's object.
    - **A node needs four cores for a login.** With fewer it leaves the provider out, says so in its log and goes on ([0073](0073-the-root-server-and-the-boot-manifest.md), rule 2).
    - dm needs a WIT and a key of its own (rule 8). **Until the process manager attests programs (C49), the root server does so by the grant that it gives:** it started the program from an image that the boot checked. The provider has a list of the grants' roles with a principal for each, and gives a WIT for the caller's principal and no other. [0022](0022-spiffe-and-wimse-workload-identity.md), rule 7 says so, and the project owner agreed on 2026-12-31.
    - **A bind to the provider's own login interface rests on a grant from the boot manifest,** since nobody has a token before the login ([0015](0015-jwt-tokens-and-oidc-identity.md), rule 1). `aspis.people/1` is the other way round: whoever wants it shows tokens, and a grant alone is never enough.

22. **Where the provider's key is.** *Its place in the tree is built, and who may write there, and its purpose in the key service, in test images (L4). The ceremony makes both keys and the first record, in test images (L6). A change of the key after a step back of the date is built too (rule 6). Not built: a change of the key at a set time.*
    - **It is in the node's key service** ([0086](0086-key-records-and-the-key-service.md)), under a purpose of its own, `token`, and never leaves it. dm's key has one too, `session`. The ceremony makes both, with the realm's other keys.
    - The key service signs the digest that `aspis-token` gives it (rule 1), with an empty context.
    - **Its `kid` is its thumbprint** (rule 3). Its public half is a record in the authorization tree. So a manager trusts it because the tree's root is signed, and no key is fetched over the network.
    - A realm has 1 to 4 such keys at one time. **Each has a slot in tree 0** ([0084](0084-the-authorization-trees-format.md), rules 4 and 9), so a reader finds all of them at four paths. A key that no token needs is deleted and not revoked, so that its slot can be used again.
    - A new one is in the tree before the first token that it signs. **The provider's library signs with no key that isn't there.** When a key is changed for its age, the old one is to stay until its last token has ended: 3,600 seconds and the leeway. When the date went back it leaves at once (rule 6).
    - **Only the provider and the ceremony may write these records.** The provider has a role of its own at the authorization service (rule 23), and the ceremony writes the first key.
    - The keys for tokens to the outside, and more than one provider, stay open in D89 and D88.

23. **People and groups.** *Built, on the host. The program serves the three methods that read, in test images. Two policies for `aspis.people/1` ship. Everybody may bind it for themselves, and administrators for everybody ([0092](0092-the-node-pdp-and-the-policy-service.md), rule 11). Not built: methods for changes and the policy for them (L10).*
    - **The tree has who exists:** a person's name, their state and their groups. The provider's object has what they log in with (rule 16), and only the person's ID is in both. A new person is active in the tree at once, and waits because the provider has no passphrase for them.
    - **The provider's role at the authorization service** is `provider` of `aspis.authz/1`. It writes the records of people and groups, the token keys, and nothing else. It ends people one at a time. Its changes have a share of the audit log's room of their own, so neither it nor the registry can use up the other's.
    - **Each change is one record in one set,** and the set names the epoch in which it was checked. If another set comes first, everything is checked again. An account's row is stored first with a mark, the tree is changed second, and then the mark goes. After a crash the provider settles a marked row by looking at the tree.
    - **`aspis.people/1`** (`0x0237`, unpublished) has three methods, which only read. `logins` and `accounts` are the group `see`, for whoever looks after the realm's people. `me` tells a person about themselves, and has no argument that could name another. The PDP is asked each time.
    - **The PDP is asked for each change too.** Until L10 that is one action for all of them. Then the library refuses what no policy may allow:
      - **Only an active administrator touches an administrator,** the group `administrators`, or a group in it. This check can only refuse, so it is no second decision beside the PDP's.
      - **No change takes away the last administrator who can log in:** an active one with a passphrase, or with an unused code that has no end. One whose code ends after 7 days isn't enough. So this one can't be removed, suspended or taken out of the group, and gets no new code.
      - **Nobody becomes an administrator with a code from somebody who is none.** Whoever made a code knows it, and whoever used it chose the passphrase. So somebody who may only manage people could make an account, wait until its person is made an administrator, and log in as them. An active administrator first makes the person a new code, which ends the old one and the passphrase. That holds for each person whom a change brings into the group, over any number of groups, whether they are active or not. The code of the realm's ceremony is as good as an administrator's.
      - **No code for an administrator is made while an earlier change may still arrive, or may have arrived unseen.** After the provider's start, and after a lost answer, a change can arrive for up to a minute. That change was checked while this person could log in, and with both nobody might be left. **The minute alone isn't enough,** because a node may decide on a tree that was last confirmed ten minutes ago. So the provider waits until its tree was confirmed as the newest after that minute. Meanwhile somebody who isn't an administrator makes no code for anybody, since the change may make an administrator of that person.
      - **A group is never in itself,** over any number of steps. More than 8 levels of groups are refused. Only an empty group is removed, and the group `administrators` never is.
    - A person's name is one person's, and a group's one group's. A removed person's name is free again. The ID never is, and rights go by the ID.
    - **The provider alone removes people.** The registry refuses them ([0095](0095-admission-enrollment-and-the-rpc-ca.md), rule 4), which is Claude's default. Its role at the authorization service isn't narrower for that.
    - **Any other service that adds somebody to the group `administrators` first asks for a new code,** as the provider does. None does so today. The emergency way ([0092](0092-the-node-pdp-and-the-policy-service.md), rule 11) will have to.

24. **How tokens get to a manager.** *Built. The interface's minor is unpublished until the login has used it.*
    - They come with the ordinary bind, in the arm `tokens` of its credentials, by `aspis.bind/1` 1.1 ([0072](0072-the-bind-interface-and-bootstrap-binding.md), rules 1 and 4). A request with the three longest tokens has 28,308 octets without its header, and a renewal 27,622.
    - `word` gives the manager's word (rule 6). It needs no credentials.
    - The answer to a bind has the session's number, and the value of the node's count at which the session ends without a renewal.
    - **`renew` shows new tokens for that number.** It works only through the same bind capability: any other number is `session_ended`. And it works only for the same person and the same program: for others it is `bind_refused`, and the session goes on. The manager first looks what became of the session's own paths, so a new token brings back nobody whose session is over. Then it checks the tokens, and asks the whole question again. A refusal leaves the session as it was, until its old end.
    - Of the program's side there is `TokenBinder` in `crates/session`. It asks for the word, has the program make a proof, and tries once more if the word is another one by then. It never sends one proof twice, since the manager may have used it up.

25. **A bind with tokens, in this order.** *Built, in `crates/enforce`.*
    1. **The grant's bounds,** as below the bootstrap line. Tokens never widen a grant.
    2. The manager learns the newest tree and the realm's token keys from the PDP (`newest` and `realm` of `aspis.pdp/1`; [0092](0092-the-node-pdp-and-the-policy-service.md), rule 14). If it can't, the bind ends here, and the tokens weren't looked at.
    3. **The WIT, the access token, the proof** (rules 7 to 9).
    4. **The proof is noted as used before anybody is asked about the person.** So a bind that fails later has used it up too.
    5. The program itself has to have a principal's record in the tree, and one that isn't revoked. The PDP isn't told of the program, so it can't say.
    6. **The question:** may this person do each of these methods to this object, as the object is now? `discover` comes first. All batches are sent, whatever the first one says ([0072](0072-the-bind-interface-and-bootstrap-binding.md), rule 3).
    7. A permit from an older tree than the newest one that the manager knows doesn't count ([0085](0085-cedar-schemas-and-the-authzen-profile.md), rule 8).
    8. The session opens, tagged with everything that the answer rests on, the person and the program always among it.
    - **What a refusal tells:** `token_rejected` with its reason (rule 11) for tokens; `no_such_object` if there is no such object, or if the person may not know of it; `bind_refused` for anything else that isn't allowed, with how recent a login would do, if the PDP says so; `overloaded` or `tree_too_stale`, with a wait, if nobody can say now; and `resource_limit` where there is no room.
    - **A refused try is to be noted in the log with the person's object ID** (the project owner, 2026-12-31). *Decided, not built.* The line stays as long as the log keeps it, 30 days unless the realm's administrators set more ([0096](0096-logs-crash-records-and-health-on-one-node.md), rules 2 and 6). What a person was allowed to open is noted nowhere.
    - **Without credentials** a bind is `bind_refused`. The exception is a client whose grant has a role on the server's own list of clients below the bootstrap line. That list is empty unless the server fills it, and nobody is asked about those clients.
    - **Not taken yet:** a bind from another node, and one of an object without an ID (rule 6). Both are `bind_refused`.
    - *Open:* the time isn't hidden. For an object that doesn't exist the PDP isn't asked, so whoever measures can tell that from one that they may not know of.

26. **What ends a session, and what makes the manager ask again.** *Built.* The rules are [0016](0016-authorization-sparse-merkle-tree.md), rule 6, [0019](0019-authzen-decision-protocol.md), rule 8 and [0085](0085-cedar-schemas-and-the-authzen-profile.md), rule 8. This is what `crates/enforce` makes of them:

    | What happens | What the manager does |
    |---|---|
    | One of the session's paths was newly revoked, alone or with a whole branch | Ends it at once |
    | The same, but all that was revoked is exactly principals whom an attribute of the object names, none of them the session's person, its program or this node | Asks again |
    | The program's own record is gone from the tree, without a marker. The PDP isn't told of the program, so asking it would help nobody | Ends it at once |
    | Any other path is gone without a marker, or a path changed; a static policy or the schema changed; an attribute of the object or what it is in changed; a directory was moved or taken away and the object is in one | Asks again, first about sessions whose own person or program changed |
    | The PDP answers from another tree than the newest one that it had named | Learns the newest tree anew. Until then no session does anything |
    | A new tree in which nothing of that happened | Nothing. The session goes on, once the manager has looked |
    | The permit's `expires` has come | Asks again |
    | A key that signed its tokens is no longer the realm's | Ends it |
    | Its tokens have ended, and nobody renewed it | Ends it, at the first end of the two with the leeway that the check itself has (rule 7) |

    - **Two of these are the project owner's decisions.** Of 2026-12-24: when somebody is removed whom only an attribute names, such as a file's owner, the manager asks again about the sessions of others on that file, keeps each if the answer is still yes, and ends it only on a no. Of 2026-12-25: while a manager asks again, the session does nothing new, and it ends if no answer comes in time. The times themselves are Claude's defaults (rule 27).
    - **After a yes** the new answer's tags take the place of the old ones, and need no more room than the difference. If there is no room for that difference (rule 28), the manager couldn't notice what becomes of the permit, so that session ends all the same. **After a no** the session ends, with all its badges.
    - What was revoked already when the last yes was given ends nothing again.
    - A session that a method of another session makes acts with the same tokens. It is asked about at its first use, and ends with them. Only the bound session can be renewed, and that renews the others.
    - The client hears `expired` where a time was over, and `revoked` otherwise. If the session ended while the manager was idle, its capability is gone, and the client hears `unknown`. For all three it does the same: it binds anew.
    - **How the manager hears of a new tree:** the PDP has an eventcount that advances with each one. A manager with sessions looks at it before each use of a session, and once a second when it is idle. Then it asks what became of its paths, up to 512 in one call (`fates`).
    - *Open:* **a suspended program isn't noticed.** The PDP is asked about the person, and a suspension is only a change of the program's record. So a program that is suspended while a person uses it goes on, and may bind again, until its WIT ends. A removed one ends at once.
    - **A suspended owner closes nothing to others** (the project owner's decision of 2026-12-24; [0085](0085-cedar-schemas-and-the-authzen-profile.md), rules 8 and 13). A suspension is a change of a record, so the manager asks again about every session on that owner's things. Those of others go on after the yes, and the suspended person's own end on the no. The check needed nothing more for it, and is tested with a model of the PDP and with the real one.

27. **While the manager asks, and when nobody answers.** *Built. The times are Claude's defaults, each a constant in `crates/enforce/src/limits.rs`, but for the one that is the realm's.*

    | Time | Value |
    |---|---|
    | From a new tree, or whatever else made the manager ask, to an answer. Then the session ends. A later tree doesn't begin the time anew | 60 s |
    | The same after a permit's `expires`, since each second would be access that nobody gave | 10 s |
    | Since somebody last confirmed that the tree is the newest one. Then every session ends, and nobody new gets in | The realm's choice, from 2 minutes to 24 hours, and 600 s if it chose nothing. The project owner decided this for new access on 2026-12-22, and on 2026-12-31 that all open sessions end at the same time |
    | Between two questions whether that is still so | 60 s |
    | For one call to the PDP; for a new session with it, its eventcount included | 5 s; 1 s |
    | After which a bind begins no further call; the same for one use of a session | 10 s; 2 s |

    - **While it asks, a session does nothing.** A request that comes on it has its own session asked about first. No further call begins after 2 seconds. If there is no answer by then, the client gets `overloaded` with a time to wait, and nothing ran (the project owner, 2026-12-26). So the manager holds no request: the client's runtime comes again by itself, a few times and never past its deadline. No other badge of the session is given out meanwhile either. What the client holds already, such as mapped memory, stays until the answer.
    - **The last call may still take its 5 seconds.** So one use of a session can keep the manager for up to 7 seconds, and one bind for up to 15, with a second more if the time service has to be asked for the date. A manager with one thread serves nobody else meanwhile. A call isn't cut shorter, since a hard question takes the PDP up to 4 seconds, and would never be answered then.
    - **A PDP that is away lets nobody new in.** An open session goes on as long as no newer tree and nothing else makes the manager ask, until its tokens end or the realm's time without a confirmation is over. What the PDP says to one client's bind, such as `overloaded`, is nothing to the open sessions of others.
    - **A PDP that ended or hangs takes at most a fifth of the manager's time.** After a call without an answer the manager waits four times as long as the call took, at least 1 second and at most 20, before it asks again. Everybody else is served meanwhile. The price is that nobody new may get in for up to 20 seconds after a PDP that hung is well again. If the PDP itself says how long to wait, the manager waits that long, and never more than 5 seconds.
    - After a new run of the PDP, whatever is in a directory is denied to new binds until the directories' manager has said again where they are ([0092](0092-the-node-pdp-and-the-policy-service.md), rule 4). **An open session on such a thing is asked about too, and ends if that manager wasn't quicker.** *Built (L8):* the name service is that manager, and gets there first for its own directories. It notices a new run of the PDP by itself, says where everything is, and only then asks about anybody. The enforcer knows its directories by their IDs alone, and the name service keeps a small copy of its tree for it. Another manager's object in a directory can still be asked about too early. No manager has such objects yet.
    - **The root server asks a server that checks people whether it still takes calls** on a session that the server gives it by itself ([0082](0082-supervision-of-system-servers.md), rule 7). Nobody gets that interface by a bind.
    - **A node without a date** opens no session with tokens and renews none (rule 7). An open session keeps the end that was worked out when it was opened, as a value of the node's count, which no change of the date moves.
    - **How long a tree stands is the realm's choice for open sessions too.** `newest` of `aspis.pdp/1` says it, so a manager hears of another choice with the tree that brings it.

28. **What a manager keeps.** *Built. The numbers are Claude's defaults, and a manager may have its own. The project owner agreed to the name service's 4 sessions on 2026-12-31.*

    | What | At most |
    |---|---|
    | Checked WITs, about 45 KB each with the key ready | 16 |
    | Checked access tokens, up to 4 KB each | 64 |
    | Used proofs: places that all bind grants share; that one grant can use; that each grant has for itself, beside the shared ones | 2,048; 512; 32 |
    | Sessions that were bound with tokens | 256 |
    | Of them, one person's; at the name service; at the node manager | 64; 4; 6 |
    | Different paths of the tree, over all sessions | 4,096 |
    | The same, counted for each session | 32,768 |

    - **Used proofs are counted by the bind grant, never by the program's key.** A program can have a key for each of its instances, and a bind that fails uses up its proof too. By the key, one program with four keys could have filled the memory, and kept everybody else from binding and from renewing. With 32 places of its own, which come free again after 3 minutes at most, a grant can always bind and renew a little.
    - **A question has as many calls as the time of rule 27 allows.** For an object with very many attributes only a few methods fit into one call. If all of them take more than 10 seconds, that bind never succeeds, and hears `overloaded`. The client can bind for fewer groups.
    - **What doesn't fit is refused,** with `resource_limit`. Two things make room by themselves. One is the memory of checked tokens, and such a token is just checked again. The other is a person's own sessions.
    - **A person's new session ends the one that the same person used least recently,** if they have as many as one person may (C39a's default). Its client gets `session_ended` with the reason `expired`, and binds again if it needs to. Everybody's programs may come with the same bind grant, such as the shell's, and one grant has 16 sessions at most. So without this one person who leaves sessions open would keep everybody else out.
    - A checked token is remembered by its hash. At each bind the manager still looks whether it holds now, and whether its key is still the realm's.
    - The library has no clock, draws nothing and knows no kernel. The manager gives it the node, the PDP and its own objects. **It reads an object's attributes anew each time, and notes by itself which principals they name.** So no manager can forget to say that somebody is an owner.
    - One thread is enough. Between two messages the library makes at most one call.

## Consequences

- **A bind with a person's authority carries about 21 KB**: an access token of 5,671 octets with two scopes, a WIT of 9,621 and a proof of 5,503. At the limits it is 28,308 octets.
- **Checking the three takes about a millisecond on the development Mac,** nearly all of it for signatures. **Measured in QEMU on the same Mac, on 2026-12-26,** by the guest's clock, with 85 % of a core for the manager, and with clocks around each check that aren't in the committed code:

  | What | New tokens | Tokens seen before |
  |---|---|---|
  | WIT | 3.8 to 4.1 ms | 0.06 to 0.12 ms |
  | Access token | 1.4 to 1.5 ms | 0.03 ms |
  | Proof | 1.3 to 1.7 ms | 1.3 to 1.5 ms |
  | The whole bind, with the PDP | 10 to 12 ms | 4.5 to 7.3 ms |

  - The first bind after a new tree takes 50 to 200 ms, since the PDP reads the policies first.
  - In the boot test `enforce` the manager has 7 % of a core. There a bind takes its client 0.4 to 0.8 s, the making of the proof included.
- **60 seconds are enough to ask again about every session.** In the same boot test 7 sessions took 163 to 279 ms, on 1, 4 and 8 cores, so 25 to 40 ms each. By that, 64 would take about 3 s, and all 256 about 10 s. That is an estimate: more than 7 weren't measured in QEMU. On the host, with the real PDP, 64 took 18 ms. **It isn't enough** if all 256 sessions have about 1,000 methods each. Then those that weren't used end. No interface has so many. Nor was it measured beside the largest tree, after which a PDP needed up to 42 s to answer at all ([0092](0092-the-node-pdp-and-the-policy-service.md), Consequences).
- **With the real authorization service** (the boot test `chain`), a session whose right was taken away ended 0.5 to 1.3 s after the call that took it, with a client that used the session every 50 ms. Most of that was the set. The 60 seconds of rule 27 are tested on the host, with a modeled clock, and no boot waits for them.
- **A manager that checks tokens is no small program.** The test's had at most 486 KB of heap in use, with 8 sessions, and 273 KB of stack. That is more than the 256 KiB that a thread has by default. The node manager had 480,128 octets of heap and 464,232 of stack in use, and the name service 448,992 and 547,216, most of the stack while they start.
- **A dead PDP is felt a little by everybody.** In the boot test the longest call on an open session took about 1 s, in 6 s without a PDP. At the name service a server that needs no token waited 3 s once, and then about 1 s for each try that somebody made to get in, with 5 % of a core.
- The token library, with the names that it needs, adds about 25 KB of code to a program that has the cryptography already, and its writers 12 KB more.
- **A program that binds for a person needs a WIT too**, dm first of all.
- A change of the claims is a change of every manager. That is easy within one realm on one node, and gets harder with every node.
- The managers need the time, the PDP with the realm's token keys, random octets for their word, and a place to remember `jti`s, with the date of what they forgot (rule 6).
- **A manager takes tokens as soon as it has started and knows the tree.** An earlier draft had it refuse all proofs for about a minute.
- **Every object type that is bound with tokens has to be in the list of `aspis.catalog/1/discover`** in the schema fragment of `aspis.pdp/1`, an app's types too ([0085](0085-cedar-schemas-and-the-authzen-profile.md), rule 4). Who adds an app's type is open.
- **How long a login takes, measured on 2026-12-30** in QEMU on the development Mac, on four cores, with the shares that production has or is to have, **but for the key service, which has 12% of a core here and 4% in its row for production.** With 4%, in two boots, both tokens together took 2.3 to 2.8 s and once 5.2, a bind 1.1 to 1.4 s, and a login as long as before. "Busy" is with other builds and boots on the same Mac:

  | What | Quiet | Busy, at most |
  |---|---|---|
  | A login, from the call to the answer | 4.1 to 5.6 s | 8.2 s |
  | Of it the hash | 3.5 to 4.8 s | 7.4 s |
  | Of it the two commits, and the check that nothing was restored and there is memory | 0.2 to 0.6 s, and 0.1 to 0.3 s | |
  | The first login after a start, with a code and a new passphrase | 11 to 16 s | 28 s |
  | Of it taking the hash's 64 MiB for the first time | 5.4 to 9.7 s | 14 s |
  | Both tokens | 0.5 to 1.2 s | 2.5 s |
  | The first bind with them, and the next one | 0.7 to 1.5 s, and 0.24 to 0.42 s | |
  | From a person's suspension to the end of their open session | 0.4 to 1.5 s | |
  | The provider's start, until it serves | 11.5 s | |

  - **On the screen, from the last key to the first prompt** (`login-window-times`, 2026-12-31, the same Mac with little else to do): 5.3 s for the first login, 5.1 for a later one and 5.0 for an unlock, and 6.8 and 7.4 right after the start of the provider and of the node. On Apple's hypervisor it is 2.3 to 2.6 s for each. 3.8 to 5.4 of the seconds in emulation are the hash. The goal is 10 seconds. On an emulating machine that is 1.6 times slower, the two after a start would miss it, with 10.9 and 11.8. That was with the plain pad. With the one in relief one run of each took no longer: 4.3 to 6.0 s in emulation, and 1.8 to 2.3 on the hypervisor.
  - **Binds stay below 2 seconds. A login doesn't always stay below 5.** The hash takes about 0.4 s of a core, and the provider has 10% of one, so nearly all of the wait is its share. Three things would shorten it, and none is done: a larger share, where 20% would halve the wait; a lower cost of the hash, which would weaken every stored one; and a second thread with a share of its own.
  - **For the first login after a start,** the root server could wait with the entries that follow until the provider has its memory. It doesn't.
  - These are times of an emulator. Nothing was measured on a board.
- **The provider needs 64 MiB of memory for the check of a passphrase, and keeps them reserved.** Beside them it had at most 730,016 octets of heap in use, in a small realm. Its heap may grow to 36 MiB, for the largest tree. Its stack has 1 MiB: a turn went 167,296 octets deep, and the start needs over 512 KiB once. 256 KiB are cleared after each turn.
- **While the provider checks a passphrase it answers nobody else,** since it has one thread. A renewal waits for seconds then.
- **Who can stop the provider's store from answering can stop everybody from logging in,** since a try that can't be counted isn't checked.
- **Somebody at the keyboard can make everybody wait up to 5 minutes,** by wrong tries with many names (rule 18). They can switch the machine off, too.
- **A realm has room for 512 people at this node's provider.**
- **Whoever controls the provider can be anybody in the realm.** It gets no network in its first form, and no debugger ([0082](0082-supervision-of-system-servers.md)).
- **dm holds all of a person's sessions.** A fault in dm is a fault with that person's rights.
- **Until the emergency way is built, a forgotten passphrase of the only administrator ends the realm.** That is one reason why the first realms are for trying out, and why the first production release waits for it (rule 19).
- **The two drafts can change.** ASPIS alone uses these tokens at first, so a change costs a new version of the library.
- **Records that changed with this one:** 0015, rule 2, which gave WITs to nodes, and its Consequences, which said that the profile is still to be specified; 0022, rule 10, which named one departure and no revisions; and 0085, rule 9, which left `*` open. With the provider's library: [0070](0070-the-object-id-format.md), rule 5, whose table has the numbers of two interfaces, a type and the provider's object; and 0084, rules 1, 4, 5, 9 and 10, with a person's name and the keys for tokens. With the managers' check: [0016](0016-authorization-sparse-merkle-tree.md), rule 6; [0072](0072-the-bind-interface-and-bootstrap-binding.md), rules 1 and 4; [0078](0078-the-realm-namespace-and-path-resolution.md), rule 7; [0036](0036-qemu-configuration-and-test-builds.md), rule 5, for a boot; 0085, rules 6, 8, 9 and 13; and [0092](0092-the-node-pdp-and-the-policy-service.md), rules 3, 4, 12 and 14.
- **With the node manager and the name service's check** came [0107](0107-the-node-manager.md), and edits of 0036, rule 5; 0070, rule 5; 0073, rules 2, 5, 6 and 8; 0078, rules 5 to 7 and 10 to 12; 0081, rule 3; 0082, rules 2 and 7; 0085, rule 9; 0088, rule 3; 0092, rules 2 to 4 and 11; and 0096, rule 11.
- **Records that change with the provider's program:** 0015, rule 1, and 0072, rule 4, for the bind without a token; 0022, rule 7, for who attests a program; 0073, rule 2, for a critical entry that needs four cores; 0082, rules 1 and 2, for the provider's class; 0036, rules 5, 6 and 8, for its boots; 0086, rules 7 and 11; 0088, rule 3; and 0092, rule 11.
- **What the provider waits for before production has it:** ASPIS has no enterprise number, without which no real realm can be founded ([0083](0083-the-certificate-profile-and-its-library.md), rule 9); the ceremony, which makes its key and its first contents, isn't in production; and nobody outside ASPIS has reviewed how the key service seals the node's keys ([0086](0086-key-records-and-the-key-service.md), rule 18). Beside these, a shutdown may have to clear more (`MAX_CLEARED_PAGES`), and the root server's own part of it needs more time (`WORK_MS`): with the provider's memory it took up to 7.9 of its 20 seconds, which leaves a slow machine too little to spare ([0081](0081-shutdown-reboot-and-power.md), Consequences).
  - **Settled by the project owner on 2026-12-31:** once production has the login, 288 MiB may have to be cleared, and that part has 40 seconds, after a measurement with every server at its full size. Until then it is 160 MiB and 20 seconds. *Not built.*
  - **A screen of up to 5120 × 2880 pixels, which production is to have, doesn't fit into that.** Display SVG then needs some 400 to 550 MiB, and more with more windows, as Claude reckons and nobody has measured ([0103](0103-display-svgs-surfaces-the-focus-and-the-pad.md), Consequences). It has to be measured, and it goes back to the project owner if a shutdown doesn't stay within 240 seconds.
- **Open:** what rules 17, 20, 21 and 25 to 27 mark as open; D88, D90 and D91; D89 for keys to the outside and for more than one node; and D105 for security keys, smart cards and step-up.

## References

- [0015. Security tokens](0015-jwt-tokens-and-oidc-identity.md); [0016. The authorization tree](0016-authorization-sparse-merkle-tree.md); [0019. The decision protocol](0019-authzen-decision-protocol.md); [0020. The realm's certificate authority](0020-realm-certificate-authority.md); [0022. Workload identity](0022-spiffe-and-wimse-workload-identity.md); [0063. Names](0063-names-and-the-canonical-call-text.md); [0069. Cryptography libraries](0069-cryptography-libraries.md); [0070. The object ID format](0070-the-object-id-format.md); [0072. The bind interface](0072-the-bind-interface-and-bootstrap-binding.md); [0078. The namespace](0078-the-realm-namespace-and-path-resolution.md); [0083. The certificate profile](0083-the-certificate-profile-and-its-library.md); [0084. The authorization tree's format](0084-the-authorization-trees-format.md); [0085. Cedar schemas](0085-cedar-schemas-and-the-authzen-profile.md); [0086. Key records](0086-key-records-and-the-key-service.md); [0087. Restores](0087-restores-copies-and-a-nodes-new-authority.md); [0088. Time](0088-time-on-a-node-and-between-nodes.md); [0092. The node PDP](0092-the-node-pdp-and-the-policy-service.md); [0095. Admission](0095-admission-enrollment-and-the-rpc-ca.md); [0097. The disk's passphrase](0097-a-nodes-keys-and-disk-are-sealed-under-a-passphrase.md); [0098. Copies of crashed servers](0098-encrypted-copies-of-crashed-servers.md)
- [RFC 7515](https://www.rfc-editor.org/rfc/rfc7515) (JWS); [RFC 7519](https://www.rfc-editor.org/rfc/rfc7519) (JWT); [RFC 7638](https://www.rfc-editor.org/rfc/rfc7638) (thumbprints); [RFC 7800](https://www.rfc-editor.org/rfc/rfc7800) (`cnf`); [RFC 8725](https://www.rfc-editor.org/rfc/rfc8725) (best practice); [RFC 9068](https://www.rfc-editor.org/rfc/rfc9068) (access tokens); [RFC 9449](https://www.rfc-editor.org/rfc/rfc9449) (`jkt`); [RFC 9964](https://www.rfc-editor.org/rfc/rfc9964) (AKP keys); [RFC 10073](https://www.rfc-editor.org/rfc/rfc10073) (the composite); [RFC 6749](https://www.rfc-editor.org/rfc/rfc6749) (scopes); [RFC 9106](https://www.rfc-editor.org/rfc/rfc9106) (Argon2)
- **Drafts,** which may still change, as read on 2026-12-24: [draft-ietf-wimse-identifier-04](https://datatracker.ietf.org/doc/draft-ietf-wimse-identifier/04/) (2026-10-23); [draft-ietf-wimse-workload-creds-03](https://datatracker.ietf.org/doc/draft-ietf-wimse-workload-creds/03/) (2026-10-30); [draft-ietf-wimse-wpt-02](https://datatracker.ietf.org/doc/draft-ietf-wimse-wpt/02/) (2026-08-27); [draft-ietf-jose-pq-composite-sigs-07](https://datatracker.ietf.org/doc/draft-ietf-jose-pq-composite-sigs/07/) (2026-11-23); [draft-ietf-oauth-rfc8725bis-10](https://datatracker.ietf.org/doc/draft-ietf-oauth-rfc8725bis/10/) (2026-08-21)
- [OpenID Connect Core 1.0](https://openid.net/specs/openid-connect-core-1_0.html), section 2 (`acr`, `auth_time`); [RFC 6711](https://www.rfc-editor.org/rfc/rfc6711) (names for `acr`)
- [NIST SP 800-63B-4](https://pages.nist.gov/800-63-4/sp800-63b.html), Authentication and Authenticator Management
