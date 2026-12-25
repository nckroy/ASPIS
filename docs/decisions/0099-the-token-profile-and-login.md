<!-- SPDX-FileCopyrightText: 2026 Nicole Roy -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# 0099. The token profile and login

- **Status:** Proposed
- **Date:** 2026-12-24

## Context

[0015](0015-jwt-tokens-and-oidc-identity.md) makes signed tokens the portable form of authority, and [0022](0022-spiffe-and-wimse-workload-identity.md) gives programs tokens of the WIMSE form. Both leave the profile open: which claims a token has, how long it lives, whom it is for, and how a person's token travels with the proof that the sender holds a key. The [design backlog](../design/design-backlog.md#m5-two-nodes-one-realm) asks this in D85 and D86, and the call-language specification in [L10](../design/call-language.md#l10-scope-semantics) and [L13](../design/call-language.md#l13-token-rejected-reasons). C37 builds the answer.

**Terms.** JSON is the JavaScript Object Notation. A JWT is a JSON Web Token, a signed set of statements (claims) in JSON. JOSE is the family of standards around it (JSON Object Signing and Encryption): a JWS is a signed object (JSON Web Signature), a JWK a key (JSON Web Key), and AKP the kind of key that carries its algorithm's name (Algorithm Key Pair, RFC 9964). WIMSE is the IETF's working group on Workload Identity in Multi System Environments. An **access token** says which person this is, for a few minutes. A **WIT** (Workload Identity Token) says which program this is, and which key it holds. A **WPT** (Workload Proof Token), here **a proof**, is signed with that key, for one bind (rule 6 says how much of the bind it covers). The **provider** is the realm's OpenID Provider and authorization server. The **PDP** is the policy decision point.

**It says of each rule whether it is built.** What is built is a library on the host, `crates/token` (`aspis-token`), with `grammars/token.abnf`. No program issues a token yet, and none asks for one. Issuing is C38's, and the managers' check at a bind C39's.

**How a person logs in** is in rules 15 to 22: names and passphrases, codes for new people, waits after wrong tries, and where the provider's key is. It answers D89 for a realm with one node, and the passphrase part of D105. **None of it is built.** Each rule names the step of the plan for a first login that builds it:

| Step | What |
|---|---|
| L2 | The provider's logic, on the host |
| L4 | Two new purposes of keys in the key service |
| L6 | The realm ceremony as a program |
| L7 | The provider as a program |
| L8 | The node manager, and the name service's check of rights |
| L9 | The login pad, in the display manager (dm) |

Claude drafted this record. **Every choice in it is Claude's default, but for four answers of the project owner, of 2026-12-24.** They are in rule 15, and marked there.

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
   - **A node gets no WIT.** Nodes prove themselves with certificates ([0020](0020-realm-certificate-authority.md)). [0015](0015-jwt-tokens-and-oidc-identity.md), rule 2 said that nodes receive WITs as programs do. A proposed edit takes the nodes out of it. A node that needs a WIT later is a change of both records, and of one check in the library.
   - **`acr` comes from one closed table.** It has one row, `passphrase`. OpenID Connect Core 1.0, section 2 says that the value should be a URI or a name registered by RFC 6711. This one is neither. The project has no space of URIs of its own yet, and a token never leaves the realm. The nearest registered name, `https://refeds.org/profile/sfa` for one factor, also promises how a secret is given out and replaced, which can't be said before the login is built. Whoever writes tokens for others translates.

6. **What a proof is for.** *Built.*
   - Its audience is `<object ID>/<interface ID>/<major>.<minor>`, with both IDs in their text form ([0070](0070-the-object-id-format.md), rule 2) and the minimum minor of the bind. A bind carries the interface's ID and not its name, so a manager compares what it was sent.
   - The second ID is of class `interface`. So nobody can mix the two up.
   - **It covers nothing else of the bind.** A bind also has action groups and a label ([0072](0072-the-bind-interface-and-bootstrap-binding.md), rule 1). Whoever gets the bind before the manager does, such as one who passes it on, can change both. The label carries no authority. The groups do: a program that asked for the reading methods alone could get a session with every method, if somebody left the groups out. So the groups in a bind protect a program from its own mistakes, and not from whoever passes the bind on. **What limits that one is the token's scopes and the policy, and nothing more.** A program that wants less asks the provider for fewer scopes. To cover the groups too would be a new claim. It is cheap until the first manager checks proofs (C39), and that step looks at it again.
   - **A bind with tokens is of an object that has an ID,** and the program must know it, since it signs it. [0072](0072-the-bind-interface-and-bootstrap-binding.md), rule 1 lets a bind leave the object out in two cases:
     - The bind capability names one object. The bind may still leave it out, and the manager compares the proof with the object that the capability names.
     - The manager presents no object by ID, as the drivers and each volume's storage server don't. **Such a manager can't take tokens.** Its clients hold grants, as those below the bootstrap line do. A manager that is to take tokens has to present an object with an ID.
   - **A proof is for one use.** The library gives back its `jti` and says until when to remember it (rule 7). The manager refuses the same `jti` from the same key within that time.
   - **What a manager has forgotten it refuses for good.** A date may step back ([0088](0088-time-on-a-node-and-between-nodes.md), rule 2, proposed), a little by itself, and by any amount when a person corrects it. A proof that had ended would then hold again. So a manager keeps one more date: the latest until which any proof that it forgot was to be remembered. The library asks for it at each check (`Forgotten`), and refuses a proof that was to be remembered no longer than that, whatever the date is now.
   - **A manager that starts remembers nothing,** and so it refuses each proof that may have been made before. Those are the ones that end within 120 seconds and the leeway from the first date that it has. **The price:** new proofs are taken only 65 seconds after a manager's start, if the clock is sure, and 120 if it is just sure enough. A manager for which that is too long can keep its memory on the disk instead (C39).
   - **After a large step back the same rule stops new proofs too,** until the date is nearly where it was: a correction by an hour stops them for about an hour. Up to about two minutes, no program notices.
     - Such a correction needs new token keys in any case. The tokens that were issued under the wrong date hold again when that date comes, and so do their proofs, for a manager that started meanwhile. **With new token keys, and the old ones out of the tree at once, all of them are refused,** and a manager may begin with an empty memory as at its start. L7 is to have the provider change its key after a correction by more than two minutes.

7. **Lifetimes.** *Built.* They are one table.

   | | At most |
   |---|---|
   | Access token | 600 seconds from `iat` to `exp` |
   | WIT | 3,600 seconds from `iat` to `exp` |
   | Proof | 60 seconds from now to `exp` |

   - **The leeway is the uncertainty of the clock, held to 5 to 60 seconds** ([0088](0088-time-on-a-node-and-between-nodes.md), rule 7, proposed). Past 60 seconds there is no date to check with.
   - A token holds from `nbf` minus the leeway until just before `exp` plus the leeway.
   - `iat` isn't after `nbf`, `nbf` is before `exp`, and `auth_time` isn't after `iat`. A token that lives longer than the table says is refused, however well it is signed.
   - A proof whose end is further away than 60 seconds and the leeway is refused. So a manager remembers a `jti` for 180 seconds at most: until its end and 60 seconds more, whatever the leeway is.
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
   - The work is linear in the length, and the heap that a check takes is bounded. Tests count both, and signature checks. None measures time. **What each count sees:** all signature checks, since one function makes them, and the real algorithm's are counted too; all of the heap; but of the work only what the library's loops say they look at. A new loop that says nothing isn't seen, so who adds one adds its count.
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
    | `bad_proof` | Anything else about the proof, and a proof, a WIT and an access token that don't go together: the key, the program, `wth` or `oth` |
    | `other` | Everything else: a node without a date, and a WIT that holds one of the realm's token keys. A new proof doesn't help |

12. **A signature identifies nothing.** One message has many valid signatures ([0069](0069-cryptography-libraries.md), rule 4), so one set of claims can have many texts that hold. A hash of a text may serve to find a token that was checked before, since another text is just checked anew. **It may never serve to refuse one:** what was used is known by its `jti` and the key that signed, never by its text.

13. **Where this departs from the drafts.** [0022](0022-spiffe-and-wimse-workload-identity.md), rule 10 pins them, to the revisions named above. ASPIS departs in three points. All of them hold only because such tokens never leave the realm or an ASPIS-native federation, in which everybody runs this library. Today no checker takes a token of another realm (rule 5):
    - `alg` is a private name, where credentials -03, section 5.1 allows only registered ones (0022, rule 10).
    - **An unknown claim is refused.** Credentials -03, section 5.1.2 and proof token -02, section 2.3 say that a recipient must ignore it. RFC 7519, section 4 lets an application ask for all claims to be understood.
    - **`typ` is one exact string.** Credentials -03, section 5.1.3 and proof token -02, section 2 ask that it conveys the media type `wit+jwt` or `wpt+jwt`, and `application/wit+jwt` conveys that too (RFC 7515, section 4.1.9). ASPIS refuses the long form.

    **Of RFC 9068,** whose `typ` the access token has, two things aren't taken: the long form `application/at+jwt`, which its section 4 has a recipient accept, and RS256, which its section 2.1 has everybody support.

    What a token for somebody outside the realm looks like isn't settled here.

14. **What no token has:** the epoch it was issued at, attached proofs of the authorization tree ([0016](0016-authorization-sparse-merkle-tree.md), rule 5), a number that the manager gave, or a chain of delegation. Token exchange is D90's.

15. **A person logs in with a name and a passphrase.** *Not built: L2, L7 and L9.*
    - **The project owner's answers, of 2026-12-24:**
      1. The first login is a name and a passphrase. Security keys and smart cards come later.
      2. There are two passphrases: one for the disk at each start, one for the person.
      3. The first realms are for trying out, and may be erased later. The login pad says so.
      4. F12 is the attention key. It leads to the real login pad, is pressed before a passphrase is typed, and no program ever sees it.
    - The rest of this record is about how that is done. The key's way through the input and the display is another record's.
    - **Tokens are used from the first login on.** The provider checks the passphrase and issues an access token. No service hands out rights in its place, since [0015](0015-jwt-tokens-and-oidc-identity.md), rule 1 allows a bind without a token only below the bootstrap line.
    - Other kinds of credential fit in later. A stored credential has a kind, the login call has a union of methods, and the token says which one it was (`acr`, rule 5). Which algorithms a security key or a card may use stays open in D105.

16. **What is stored of a passphrase.** *Not built: L2 and L7.*
    - The rules for a new one are those of the disk's passphrase ([0097](0097-a-nodes-keys-and-disk-are-sealed-under-a-passphrase.md), proposed; `crates/seal/src/phrase.rs`): 15 to 128 printable characters of ASCII, at least 5 different ones, and none from a short list of common ones. 15 is also the least that NIST SP 800-63B-4 asks for a password that stands alone. NIST is the National Institute of Standards and Technology of the United States.
    - **Only a hash is stored:** Argon2id (RFC 9106) with a random salt of 16 octets, 64 MiB of memory, 3 passes and one lane. The costs are stored beside it, so that they can grow. How long it takes in QEMU hasn't been measured. L7 does.
    - **The hash is in an object of the provider's, in the encrypted store, and never in the authorization tree.** Every node has a copy of the tree, with its history. A stolen node would give everybody's hash to a guesser.
    - One passphrase is checked at a time, so nobody takes the node's memory by logging in often.
    - The passphrase goes from dm to the provider in one call, in a field marked `[sensitive]`, which is never logged. Both clear their buffers.
    - *Open, for the project owner:* whether a crashed server is copied ([0098](0098-encrypted-copies-of-crashed-servers.md), proposed) while it holds a passphrase that is being typed or checked. It is asked before the first copy is made (C85).

17. **The first administrator, and everybody after, starts with a code.** *Not built: L2 the codes, L6 the first one, L9 the pad.*
    - The realm ceremony makes the first administrator's account, and no credential. So it also draws a code of 128 random bits, and hands it over with the recovery key.
    - The provider stores a hash of the code with the person's object ID. At the first login the person types name and code, and then a passphrase twice. **The code is used up in the commit that stores the passphrase.** If it was used before, the login says so.
    - Whoever has the code first becomes that person.
    - An administrator gets such a code for each person whom they add, or who forgot the passphrase. It ends after 7 days, as an unused approval of a node does ([0095](0095-admission-enrollment-and-the-rpc-ca.md), rule 1, proposed). The first administrator's has no end, or a realm to which nobody logs in for a week would be lost.
    - A new code ends the person's open sessions. Their next login says who made it, and when.
    - **The code and the recovery key never stand on a disk in the open.** The program that starts the ceremony makes a key pair in memory, for that one run. The ceremony encrypts both to it.

18. **Wrong tries cost time, and never the account.** *Not built: L2.*
    - A wrong name and a wrong passphrase get the same answer, after the same work. For a name that nobody has, the provider hashes with a made-up salt.
    - **Five wrong tries are free. Then each one doubles a wait, from 5 seconds up to 5 minutes.** That leaves at most 288 tries a day.
    - The count is on the disk before the answer goes out. After a restart the last wait begins again. Waits are measured by the node's running count, not by its date.
    - A person's count is in their own record, so nobody can push it out. Names that nobody has share a small table, whose oldest row goes first. A second count is for the pad as a whole, and only time lowers it. A good login clears that person's count and no other.
    - The next good login says how many wrong tries there were.
    - **An account is never locked for good.** NIST SP 800-63B-4 asks that a credential is disabled after at most 100 wrong tries in a row. In a realm with one administrator that would let anybody at the keyboard shut the owner out. This is a departure, on purpose.

19. **The two passphrases.** *The disk's is built ([0097](0097-a-nodes-keys-and-disk-are-sealed-under-a-passphrase.md), proposed). The person's isn't: L7 and L9.*
    - **The disk's belongs to the machine, the login's to a person.** Whoever starts the machine isn't always the one who uses it. The boot stub checks the first and hands it to nobody. The provider checks the second.
    - Nobody compares them, because no program ever has both. The pad advises against using one for both.
    - **What two don't protect against:** whoever knows the disk's passphrase and can copy the disk has every key on it, the provider's among them ([0086](0086-key-records-and-the-key-service.md), rule 6; [0087](0087-restores-copies-and-a-nodes-new-authority.md), rule 6, both proposed). They can become anybody in the realm.
    - **What is forgotten:** for a login passphrase an administrator makes a new code (rule 17), and the person's things stay as they are. If it is the only administrator's, the emergency way needs the root key's file, the recovery key and the founding node together. It isn't built either, and until it is, that realm is over. For the disk's, 0097 holds.

20. **A node without a date, and a restored one.** *Not built: L7 and L9.*
    - **No date, no token** (rule 7). Public time servers may give one ([0088](0088-time-on-a-node-and-between-nodes.md), rule 11, proposed). Where they don't, only a person can confirm the date, and nobody could log in to do it. So the provider checks the passphrase, which needs no date. If the person is an administrator, the pad shows the hardware clock's time and asks. The provider hands the answer to the time service, and then issues tokens.
    - For that the provider looks up the group `administrators` in the tree by itself. **It is the one decision that it takes without the PDP.** [0088](0088-time-on-a-node-and-between-nodes.md), rule 3, proposed, has to let the provider confirm a time. L7 proposes that edit.
    - Lowering the clock's floor is a second question, and never the same one.
    - **After a restore the provider's key and dm's are locked,** as the realm's others are ([0087](0087-restores-copies-and-a-nodes-new-authority.md), rule 6, proposed). The pad then says that the node was restored and what to do, and takes no passphrase. Only the session with the root key's file and the recovery key unlocks them. Nothing at the login pad can.

21. **A login is a session, and nothing of it is on the disk.** *Not built: L2, L7 and L9.*
    - **There is no refresh token.** dm holds a session with the provider, and gets a new access token at half of the old one's life. The session ends at log out, at a restart, when the account is suspended, and 24 hours after the passphrase was last typed.
    - dm locks the screen after 15 minutes without a key or the mouse. Programs go on, and the passphrase opens it again.
    - **If the provider dies, dm locks the screen,** since nobody can say any more who is logged in. The same person's passphrase opens it, with a new session. Sessions with managers go on until their tokens end. The provider is critical for the node ([0082](0082-supervision-of-system-servers.md), rule 1). L7 proposes that edit.
    - dm needs a WIT and a key of its own (rule 8). **Until the process manager attests programs (C49), the root server does so by the grant that it gives:** it started the program from an image that the boot checked. The provider gives a WIT for dm's principal and no other. [0022](0022-spiffe-and-wimse-workload-identity.md), rule 7 needs a sentence for that, which L7 proposes.
    - A bind to the provider's own login interface rests on a grant from the boot manifest, since nobody has a token before the login. L7 proposes that sentence for [0015](0015-jwt-tokens-and-oidc-identity.md), rule 1.

22. **Where the provider's key is.** *Not built: L4, L6 and L7.*
    - **It is in the node's key service** ([0086](0086-key-records-and-the-key-service.md), proposed), under a new purpose, `token`, and never leaves it. dm's key gets a purpose too, `session`. The ceremony makes both, with the realm's other keys. 0086, rules 3, 7 and 8 change with L4.
    - The key service signs the digest that `aspis-token` gives it (rule 1), with an empty context.
    - **Its `kid` is its thumbprint** (rule 3). Its public half is a record in the authorization tree. So a manager trusts it because the tree's root is signed, and no key is fetched over the network.
    - A realm has 1 to 4 such keys at one time. A new one is in the tree before the first token that it signs, and the old one stays there until its last token has ended: 3,600 seconds and the leeway.
    - The keys for tokens to the outside, and more than one provider, stay open in D89 and D88.

## Consequences

- **A bind with a person's authority carries about 21 KB**: an access token of 5,671 octets with two scopes, a WIT of 9,621 and a proof of 5,434. At the limits it is 27.5 KB.
- **Checking the three takes about a millisecond on the development Mac,** nearly all of it for signatures. How long it takes in QEMU isn't measured, since no program checks one yet. The library, with the names that it needs, adds about 25 KB of code to a program that has the cryptography already, and its writers 12 KB more.
- **A program that binds for a person needs a WIT too**, dm first of all.
- A change of the claims is a change of every manager. That is easy within one realm on one node, and gets harder with every node.
- The managers need the time, the realm's token keys, and a place to remember `jti`s, with the date of what they forgot (rule 6).
- **For about a minute after a manager starts, nobody can bind to it with tokens** (rule 6). After a node's start that holds for all of them, so a login may have to wait that long. Whether the managers keep their memory on the disk instead is C39's to decide.
- **Whoever controls the provider can be anybody in the realm.** It gets no network in its first form, and no debugger ([0082](0082-supervision-of-system-servers.md)).
- **dm holds all of a person's sessions.** A fault in dm is a fault with that person's rights.
- **Until the emergency way is built, a forgotten passphrase of the only administrator ends the realm.** That is one reason why the first realms are for trying out.
- **The two drafts can change.** ASPIS alone uses these tokens at first, so a change costs a new version of the library.
- **Records that change with this one,** each by a proposed edit: 0015, rule 2, which gave WITs to nodes, and its Consequences, which said that the profile is still to be specified; 0022, rule 10, which named one departure and no revisions; and 0085, rule 9, which left `*` open.
- **Records that change when the login is built:** 0015, rule 1, 0022, rule 7, and 0088, rule 3, with 0082 for the provider's class (L7); 0086, rules 3, 7 and 8, and 0087, rule 6 (L4).
- **Open:** D88, D90 and D91; D89 for keys to the outside and for more than one node; D105 for security keys, smart cards and step-up.

## References

- [0015. Security tokens](0015-jwt-tokens-and-oidc-identity.md); [0020. The realm's certificate authority](0020-realm-certificate-authority.md); [0022. Workload identity](0022-spiffe-and-wimse-workload-identity.md); [0063. Names](0063-names-and-the-canonical-call-text.md); [0069. Cryptography libraries](0069-cryptography-libraries.md); [0070. The object ID format](0070-the-object-id-format.md); [0072. The bind interface](0072-the-bind-interface-and-bootstrap-binding.md); [0083. The certificate profile](0083-the-certificate-profile-and-its-library.md); [0085. Cedar schemas](0085-cedar-schemas-and-the-authzen-profile.md); [0086. Key records](0086-key-records-and-the-key-service.md); [0087. Restores](0087-restores-copies-and-a-nodes-new-authority.md); [0088. Time](0088-time-on-a-node-and-between-nodes.md); [0095. Admission](0095-admission-enrollment-and-the-rpc-ca.md); [0097. The disk's passphrase](0097-a-nodes-keys-and-disk-are-sealed-under-a-passphrase.md); [0098. Copies of crashed servers](0098-encrypted-copies-of-crashed-servers.md)
- [RFC 7515](https://www.rfc-editor.org/rfc/rfc7515) (JWS); [RFC 7519](https://www.rfc-editor.org/rfc/rfc7519) (JWT); [RFC 7638](https://www.rfc-editor.org/rfc/rfc7638) (thumbprints); [RFC 7800](https://www.rfc-editor.org/rfc/rfc7800) (`cnf`); [RFC 8725](https://www.rfc-editor.org/rfc/rfc8725) (best practice); [RFC 9068](https://www.rfc-editor.org/rfc/rfc9068) (access tokens); [RFC 9449](https://www.rfc-editor.org/rfc/rfc9449) (`jkt`); [RFC 9964](https://www.rfc-editor.org/rfc/rfc9964) (AKP keys); [RFC 10073](https://www.rfc-editor.org/rfc/rfc10073) (the composite); [RFC 6749](https://www.rfc-editor.org/rfc/rfc6749) (scopes); [RFC 9106](https://www.rfc-editor.org/rfc/rfc9106) (Argon2)
- **Drafts,** which may still change, as read on 2026-12-24: [draft-ietf-wimse-identifier-04](https://datatracker.ietf.org/doc/draft-ietf-wimse-identifier/04/) (2026-10-23); [draft-ietf-wimse-workload-creds-03](https://datatracker.ietf.org/doc/draft-ietf-wimse-workload-creds/03/) (2026-10-30); [draft-ietf-wimse-wpt-02](https://datatracker.ietf.org/doc/draft-ietf-wimse-wpt/02/) (2026-08-27); [draft-ietf-jose-pq-composite-sigs-07](https://datatracker.ietf.org/doc/draft-ietf-jose-pq-composite-sigs/07/) (2026-11-23); [draft-ietf-oauth-rfc8725bis-10](https://datatracker.ietf.org/doc/draft-ietf-oauth-rfc8725bis/10/) (2026-08-21)
- [OpenID Connect Core 1.0](https://openid.net/specs/openid-connect-core-1_0.html), section 2 (`acr`, `auth_time`); [RFC 6711](https://www.rfc-editor.org/rfc/rfc6711) (names for `acr`)
- [NIST SP 800-63B-4](https://pages.nist.gov/800-63-4/sp800-63b.html), Authentication and Authenticator Management
