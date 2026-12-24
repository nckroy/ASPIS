<!-- SPDX-FileCopyrightText: 2026 Nicole Roy -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# 0083. The certificate profile and its library

- **Status:** Proposed
- **Date:** 2026-12-21, updated 2026-12-24

## Context

[0020](0020-realm-certificate-authority.md) makes each realm its own certificate authority (CA). It fixes who signs what, the algorithm, the names' form and the lifetimes' ceiling. It leaves the profile's details open ([design backlog, D63](../design/design-backlog.md#m4-a-founding-node-with-an-identity)): the names inside certificates, serial numbers, key identifiers, which extensions are critical, and which code reads and checks them. Part of D80 belongs here too: the lifetimes and the policy numbers. C28 builds the library ([build plan](../design/build-plan.md)).

**Terms.** X.509 is the certificate format. DER is the Distinguished Encoding Rules, the one binary form of an ASN.1 (Abstract Syntax Notation One) value that signatures cover. A CSR is a certificate signing request (PKCS #10). A CRL is a certificate revocation list. CMS is the Cryptographic Message Syntax, used here only to carry a bundle of certificates. A SAN is a subject alternative name, an EKU an extended key usage, an OID an object identifier. SPIFFE is the Secure Production Identity Framework For Everyone, and an SVID its verifiable identity document. The TBS part of a certificate is the part "to be signed". AIA is authority information access, a URL that leads to the issuer's certificates.

Accepted records settle these points:

- Every certificate, CSR and CRL is signed with `id-MLDSA65-RSA3072-PSS-SHA512` (RFC 10073), OID 1.3.6.1.5.5.7.6.41 ([0020](0020-realm-certificate-authority.md), rule 2).
- Every primitive comes from `aspis-crypto`, and nothing is identified by a hash that covers signature octets ([0069](0069-cryptography-libraries.md), rules 2 and 4).
- A parser at a trust boundary is fuzzed before it is done ([0068](0068-the-fuzzing-and-differential-testing-gate.md), rule 1).
- User programs are `no_std` ([0035](0035-toolchain-image-linkage-and-esp-layout.md), rule 5).

What the research and the first probes found, on 2026-12-21:

- **Every path ASPIS accepts has one shape.** Intermediates have path length 0 and every node trusts one anchor ([0020](0020-realm-certificate-authority.md), rules 1 and 10). So a path is always leaf, one CA certificate, root.
- **A constraint on one kind of name doesn't limit the others.** RFC 5280, section 4.2.1.10 applies a restriction only when a name of that form is present. An HTTPS CA limited only to DNS names could issue a node's identity URI.
- **SPIFFE wants both usages.** Its X.509-SVID standard requires `serverAuth` and `clientAuth` together whenever the EKU extension is present.
- **UUID-based policy numbers fail.** The `const-oid` crate, which every RustCrypto format crate uses, holds each arc in 32 bits. An OID such as `2.25.<uuid>` makes the whole certificate unreadable.
- **The candidate libraries.**
  - `x509-cert` 0.3.2 decodes RFC 10073's own certificate and encodes it back to the same octets. It accepts some input that isn't DER, or that RFC 5280 forbids (rule 2).
  - `rustls-webpki` refuses every certificate with a URI name constraint, so it can't check ASPIS's chains. Its license, ISC, isn't on [0008](0008-mpl-2.0-license.md), rule 4's list.
  - `certval` checks such paths, our composite included. It always brings `p256`, `p384` and `p521`, which [0069](0069-cryptography-libraries.md) keeps out of the product.
- **Standards.** RFC 10073, RFC 9608 and RFC 10007 are current, with no updates. RFC 5280 is still the X.509 profile, updated by RFCs 6818, 9549, 9598, 9608, 9618, 9925 and 10007. Its updates 8398 and 8399 are obsolete.

Claude drafted this record, and its rules are Claude's defaults. They are open until the project owner accepts it.

## Decision

1. **One fixed path shape: leaf, one CA certificate, root.** There is no path building. The validator takes a leaf, at most 8 candidate CA certificates, one trust anchor, the realm the peer should be in, the time, and a stated purpose.
   - The purposes are an RPC node, a workload, an HTTPS server and the tree-signing key (rule 7). A certificate for one purpose never passes for another.
   - It accepts one signature algorithm, and verifies at most 9 signatures. Cheap checks come first.
   - More than 8 candidates is an error. The validator never drops some and goes on.
   - The time must be inside the dates of all three certificates, the root's too.
   - A cross-certified peer has the same shape: the other realm's CA, signed by this realm's root ([0020](0020-realm-certificate-authority.md), rule 10). Only an RPC CA is cross-certified, so an HTTPS server must be in the root's own realm.
   - **The answer is never "trusted".** It is "a valid path, now check the tree", and it doesn't give out the peer's key until the caller says what the authorization tree holds ([0020](0020-realm-certificate-authority.md), rule 7). For the tree-signing certificate the second check is the root's CRL.
   - **The tree is asked about both certificates of the path,** each in the tree of the realm that issued it. The leaf is looked up in the peer's realm, and the CA's certificate in the root's own. Inside one realm that is one tree, asked twice. For a cross-certified peer it is two, and only this realm's own can say that it has stopped trusting the other ([0020](0020-realm-certificate-authority.md), rule 10). The key stays back unless both are listed as in force.
   - Certificate chains of the public Web are out of scope.
2. **Strict DER, in one crate, `aspis-x509`.** It is `no_std` with `alloc`, and forbids `unsafe`.
   - Decoding has three steps. A scan checks the length, the nesting depth and the number of elements, before anything is allocated. Then `x509-cert` decodes. Then the value is encoded again, and input whose octets differ is refused. So there is never a doubt about which octets were signed.
   - The scan's limits: a certificate or a request is at most 16 KiB and 512 elements, one extension's value 256 elements, and nothing nests more than 16 deep. A certificate has at most 16 extensions, and a name at most 16 parts. Rule 10 gives the CRL's and the bundle's limits.
   - ASPIS checks what that doesn't catch: a CRL date before 2050 written as GeneralizedTime, a name part that is empty or holds two attributes, an empty key usage, a serial number that is zero, negative or over 20 octets, parameters on the algorithm, a repeated extension, and empty lists. The scan also refuses an OID with zeros in front of one of its numbers, which `const-oid` accepts and writes back unchanged.
   - `x509-cert` and `der` supply types and decoding, pinned to exact versions (0.3.2 and 0.8.3), with default features off. ASPIS writes the DER writer, the profile checks, the validator and the CMS bundle.
   - Signing is two steps, because the key service signs in another process. The writer gives the octets to sign. Given the signature, it checks it, decodes its own output and checks the profile. So the library never returns a certificate it would refuse. It decodes and checks once before signing too, so the key service is never asked to sign one.
3. **Names.**
   - **A CA's name** is the realm's domain as domain components, then a common name with a role and a generation, such as `DC=org, DC=example, CN=ASPIS RPC CA G1`. The roles are `ASPIS Root CA`, `ASPIS RPC CA`, `ASPIS HTTPS CA` and, though it isn't a CA, `ASPIS Tree`. A new key gets a new generation, and so a new name.
   - **A leaf** has an empty subject and a critical SAN. A readable name could disagree with the SAN.
   - **A node or workload** has exactly one name, the URI `spiffe://<realm-domain>/<object-id-text>` ([0022](0022-spiffe-and-wimse-workload-identity.md), rule 2), and `grammars/identity-uri.abnf` gives its form. It has no port, user, query, fragment, second slash, uppercase letter or percent sign.
   - **An HTTPS server** is named by DNS names in the realm's domain, each once and written in lowercase. A wildcard name is refused.
   - **A node differs from a workload by its object ID.** A node's has class `node` and the number `0xf000`; a workload's has class `principal`.
   - **The founding node's first certificate** ([0029](0029-founding-node-self-signed-certificate.md)) has `CN=<node UUID>` as both subject and issuer, because RFC 5280 doesn't allow an empty issuer.
   - **A realm's domain** is 2 to 8 lowercase labels of letters, digits and hyphens. The last starts with a letter, so a domain is never an IP address. It is at most 249 octets, so that `pki.<realm>` (rule 5) still fits DNS's 253. `none.invalid` is refused, because rule 6 uses it for "no host".
   - Names are compared octet for octet.
4. **Numbers.**
   - **A serial number** is 16 random octets with the top two bits set to `01`: positive, of fixed length, with 126 random bits. No CA has to share a counter.
   - **A key identifier** is the first 160 bits of SHA3-256 over the public key's 2,350 octets.
   - **A certificate is named** by its issuer and serial number, or by SHA3-256 of its TBS part. The library has no "fingerprint" of a whole certificate, because the hash would cover the signature ([0069](0069-cryptography-libraries.md), rule 4).
   - **A realm has a fingerprint,** which a person compares to know that a root is the right realm's (C35, `aspis_x509::fingerprint`). It is SHA3-256 over the text `aspis.realm.fingerprint/1`, a zero octet, the length of the realm's domain in two octets, big-endian, the domain, and the root's `SubjectPublicKeyInfo` in DER. It is printed as 64 hexadecimal digits. It covers the key and not the certificate, so a root's certificate made again with the same key keeps it. It is Claude's default, and hard to change once a real realm has shown one.
   - **A profile has a number,** which a certificate's record in the authorization tree names ([0084](0084-the-authorization-trees-format.md), rule 9). `aspis_tree::record::profile` has the same table.

     | Number | The certificate |
     |---|---|
     | 1 | A realm's root |
     | 2 | The RPC CA |
     | 3 | The HTTPS CA |
     | 4 | The tree-signing key |
     | 5 | The founding node's first |
     | 6 | A node, by the RPC CA |
     | 7 | A workload, by the RPC CA |
     | 8 | An HTTPS server |
     | 9 | The RPC CA of another realm, which this realm's root has certified |

     A record lists a certificate for the use that its number says, and for no other. So a workload's record never lets a certificate open a node's connection. A CA's record has 2, 3 or 9, as the leaf's use and realm ask. Any other number lists nothing: `aspis-tree-replica` then says "not listed", as if there were no record.
5. **The extensions, and which are critical.** A certificate has exactly its column, and the validator refuses anything more or less. "Critical" means that a verifier that doesn't know the extension must refuse the certificate.

   | Extension | Root | RPC CA | HTTPS CA | Node, workload | HTTPS server | Tree-signing key | Founding node's first |
   |---|---|---|---|---|---|---|---|
   | `basicConstraints` (2.5.29.19), critical | CA, no path length | CA, path length 0 | CA, path length 0 | not a CA | not a CA | not a CA | not a CA |
   | `keyUsage` (2.5.29.15), critical | `keyCertSign`, `cRLSign` | same | same | `digitalSignature` | same | same | same |
   | `subjectAltName` (2.5.29.17) | none | the URI `spiffe://<realm>`, not critical | none | one URI, critical | 1 to 16 DNS names, critical | none | one URI, critical |
   | `nameConstraints` (2.5.29.30), critical | none | rule 6 | rule 6 | none | none | none | none |
   | `extKeyUsage` (2.5.29.37) | none | `serverAuth`, `clientAuth` | `serverAuth` | `serverAuth`, `clientAuth` | `serverAuth` | ASPIS's own purpose alone, critical | `serverAuth`, `clientAuth` |
   | `certificatePolicies` (2.5.29.32) | none | the realm's node policy | the realm's server policy | node policy | server policy | none | none |
   | `subjectKeyIdentifier` (2.5.29.14) | yes | yes | yes | yes | yes | yes | yes |
   | `authorityKeyIdentifier` (2.5.29.35), the key identifier only | none | yes | yes | yes | yes | yes | the genesis key's |
   | `authorityInfoAccess` (1.3.6.1.5.5.7.1.1), `caIssuers` | none | none | none | its CA's bundle | its CA's bundle | none | none |
   | `cRLDistributionPoints` (2.5.29.31) | none | the root's CRL | the root's CRL | none | none | the root's CRL | none |
   | `noRevAvail` (2.5.29.56; RFC 9608) | none | none | none | yes | yes | none | yes |

   - An extension not marked critical above is not critical.
   - `noRevAvail` tells a verifier outside ASPIS that the issuer publishes no revocation data. ASPIS's own verifiers still check the tree.
   - The URLs are `http://pki.<realm>/root-g<n>.crl`, `/rpc-g<n>.p7c` and `/https-g<n>.p7c`, where `<n>` is the CA's generation.
6. **Name constraints cover every kind of name a TLS verifier reads.** These are the octets of each constraint's base, chosen so that OpenSSL and Go should read them alike. An empty excluded URI isn't used, because the two disagree on it. OpenSSL 4.1.0 was run on these octets and refuses what they should refuse. Go's reading comes from its source, and wasn't run.

   | CA | Permitted | Excluded |
   |---|---|---|
   | RPC CA | URI host `<realm>`: `86`, length, `<realm>` | every DNS name: `82 00`; every IPv4 address: `87 08` and 8 zero octets; every IPv6 address: `87 20` and 32 zero octets |
   | HTTPS CA | DNS `<realm>` and what is under it: `82`, length, `<realm>`. URI host `none.invalid`, which no real name matches: `86 0c 6e 6f 6e 65 2e 69 6e 76 61 6c 69 64` | every IPv4 and every IPv6 address, as above |

   - The entries stand in this order, with no `minimum` or `maximum`. ASPIS's validator compares the whole extension with the one expected value.
   - **A known limit: e-mail names and directory names aren't constrained.** The EKU keeps an e-mail name from being used for mail. Only ASPIS's own rule that a leaf's subject is empty limits directory names, so a verifier outside ASPIS that trusts a subject's common name isn't protected.
   - If one realm is `example.org` and another is `b.example.org`, the first realm's HTTPS CA can certify names inside the second.
7. **The root certifies the tree-signing key.** So a stolen or replaced tree key has an answer, and nodes keep one trust anchor.
   - The certificate's subject is a name in the CAs' style, `CN=ASPIS Tree G1` under the domain, since RFC 5280, section 4.1.2.6 wants a name somewhere. It has no SAN, so it can't pass for a node or a server.
   - It isn't a CA. Its key usage is `digitalSignature` alone, and its one, critical EKU is ASPIS's own: arc `.2.1` under the enterprise number (rule 9).
   - Its generation only grows, and a node compares it. What a node keeps, and what an expired CRL means to it, is the authorization service's record to settle.
   - The validator accepts it for the tree purpose only, through a function of its own, whose answer asks for the root's CRL.
8. **Lifetimes.**

   | Certificate | Life |
   |---|---|
   | Root | 20 years (7,305 days) |
   | CA, tree-signing key | 3 years (1,096 days) |
   | Node, HTTPS server, founding node's first | 7 days |
   | Workload | 1 day |

   - A certificate's life starts 60 seconds before it is issued, for clocks that differ. The 60 seconds are part of the life, so 7 days stays the ceiling of [0020](0020-realm-certificate-authority.md), rule 7. Both ends count.
   - They are the writer's defaults. The validator holds only leaves to a fixed ceiling, 7 days.
   - The writer refuses a certificate that would outlive its issuer's. The validator doesn't compare the two: it checks the time against all three certificates (rule 1), so a leaf can't be used after its CA's certificate or its root's ends.
9. **Policy numbers come from one enterprise number and the realm's ID.** An enterprise number is the arc under 1.3.6.1.4.1 that IANA (the Internet Assigned Numbers Authority) gives an organization, written `<PEN>` here.
   - A realm's policies are `1.3.6.1.4.1.<PEN>.1.<a>.<b>.<c>.<d>.<e>`, then `.1` for nodes and workloads or `.2` for servers. The five arcs are the first 140 bits of SHA3-256 over a tagged frame, `text("aspis.policy/1")` then `octets(realm ID)`, 28 bits each, big-endian. The frame is that of [0070](0070-the-object-id-format.md), rule 9.
   - A realm with an arc of its own may use that instead, if it has at least 3 numbers and each policy fits in 32 octets.
   - **The project owner registers an enterprise number for ASPIS,** with a role address as its contact, as decided on 2026-12-22 (Q3 of the M4 design questions). There is no number yet. Until there is one, tests use 32473, the number RFC 5612 reserves for documentation. The library refuses it outside tests, and `cargo xtask check-production` refuses an image that holds it. So no real realm can be made before the number exists.
   - **The tests' number is a feature of its own, `example-number`** (C35). `testing` turns it on too, but also has a path validator that takes any check of a signature, and Cargo gives a feature to every program of one build. So a test build of the programs turns on `example-number` alone. `cargo xtask` lists the manifests that may: the fuzz workspace, and what makes or checks a realm's certificates (`X509_EXAMPLE_USERS` in `xtask/src/main.rs`). The libraries among them may only for their own tests.
10. **CSRs, CRLs and bundles are the smallest form that serves.**
    - **A CA's CSR** proposes what [0020](0020-realm-certificate-authority.md), rule 8 lists, and also the key identifier, the EKU and, for the RPC CA, its SAN. The root and every partner sign from the same request. Whoever signs says which realm and which policies it expects, so a request can't choose them. For a leaf, the CA takes only the key from the request.
    - **The CRL** is one full list for each generation of the root. It has a number of at most 64 bits that only grows, a next update, and the revoked serial numbers in ascending order. There is no delta, partitioned or indirect CRL. It covers the CA certificates, the cross-certificates and the tree certificate. Its only extensions are the root's key identifier and the number. A revocation may give a reason, one of RFC 5280's codes 1 to 5 and 9, and nothing else. A CRL has at most 1,024 revocations, 16,384 elements and 64 KiB.
    - **The bundle** is a CMS `SignedData` with certificates and no signers. Its certificates stay undecoded, since a partner may sign one with an algorithm ASPIS doesn't have. It holds 1 to 16 of them, each at most 16 KiB, and is at most 256 KiB.
11. **ASPIS never fetches a URL from a certificate.** A peer sends its chain. The URLs serve verifiers outside ASPIS.
12. **Tests.**
    - RFC 10073's own certificate is the first vector. It must decode and verify, and fail every purpose.
    - `certval`, pinned, is the differential oracle: whatever ASPIS accepts, it must accept. It stays in the fuzz workspace, in a package of its own ([0068](0068-the-fuzzing-and-differential-testing-gate.md), rule 3).
    - Five fuzz targets cover the certificate, the CSR, the CRL, the bundle and the path. The certificate's also compares the identity URI's parser with `grammars/identity-uri.abnf`.
    - **The gate isn't passed yet.** The targets have had only runs of a few seconds. The CPU-hour for each target and the coverage review that [0068](0068-the-fuzzing-and-differential-testing-gate.md), rule 5 requires are still owed.

## Consequences

- **Outsiders can check ASPIS's chains with ordinary software,** if it knows the composite algorithm. The profile stays inside RFC 5280 and the X.509-SVID standard.
- **The names, the constraints and the policy numbers are hard to change** once a real realm exists: they sit in certificates that live for years and that partners copy. The rest is code or a setting.
- **A build-time dependency is under Unicode-3.0 too.** `x509-cert`'s derive macros use `unicode-ident`, whose license is `(MIT OR Apache-2.0) AND Unicode-3.0`. [0008](0008-mpl-2.0-license.md), rule 4 allows that license. The crate runs only while ASPIS is built and is never linked into an image. It is already in the product's lock file, for the boot stub's macros.
- **The dependency is young.** `x509-cert` 0.3.2 was 5 days old when it was pinned. It differs from 0.3.1, a month old, only in the OID of one CRL extension, which 0.3.2 corrects and this library refuses.
- **Some `unsafe` sits below the parser.** `x509-cert` forbids it. `der` has four pointer casts and `const-oid` one, each from a type to a transparent wrapper of it, and `flagset` has one constructor that skips a check, called on constants only. They were read ([call-language L39](../design/call-language.md#l39-third-party-parsers)). The targets of rule 12 reach them through ASPIS's wrapper.
- **The tree must list the certificates the root issues,** cross-certificates too, as [0020](0020-realm-certificate-authority.md), rule 7 has every CA record what it issues. A CA whose certificate the tree doesn't list has no valid peers. So whatever makes a realm, certifies a CA or cross-certifies a partner must write the record before the certificate is used.
- **Old CRLs can be replayed.** The library gives out a CRL's number and dates. What a node remembers and compares comes with the authorization service.
- **A web of trust between public sites isn't served.** Login pages and other edge endpoints need a Web PKI library, which later records choose.
- **Accepted records change with this one.** The edits to these three are in a commit of their own, which no later one of C28 changes, so they can be refused alone. Undoing that commit conflicts only in the date lines of two design notes, the [design backlog](../design/design-backlog.md) and the [certificate authority's note](../design/realm-certificate-authority.md). This record is refused alone by removing it, its row in the index and the links to it. C28's code then has no record.
  - [0020](0020-realm-certificate-authority.md): the Context cites the newer TLS draft. Rule 1 says what each CA excludes, and that the root also certifies the tree-signing key. Rule 7 leaves that certificate out of the seven-day limit, and lets the root's CRL revoke it inside ASPIS. Rule 8 adds the key identifier, the EKU and the RPC CA's SAN to the request.
  - [0029](0029-founding-node-self-signed-certificate.md): the Context and Consequences say what the root signs.
  - [0068](0068-the-fuzzing-and-differential-testing-gate.md), rule 2: ASPIS's own parsers forbid `unsafe`. A third-party parser is fuzzed through ASPIS's wrapper, and its `unsafe` is reviewed.

  Without the edit to 0020, rules 1 and 7, rule 7 here falls, and nodes need another way to trust the tree-signing key. Without the edit to 0020, rule 8, a CA's request drops the three additions. Without the edit to 0068, rule 2 here conflicts with it, because `der` isn't free of `unsafe`.

## References

- [RFC 5280, X.509 certificate and CRL profile](https://www.rfc-editor.org/info/rfc5280), with its updates [RFC 9549](https://www.rfc-editor.org/info/rfc9549), [RFC 9608, `noRevAvail`](https://www.rfc-editor.org/info/rfc9608), [RFC 9618](https://www.rfc-editor.org/info/rfc9618) and [RFC 10007](https://www.rfc-editor.org/info/rfc10007)
- [RFC 10073, Composite ML-DSA for use in X.509](https://www.rfc-editor.org/info/rfc10073)
- [RFC 2986, PKCS #10](https://www.rfc-editor.org/info/rfc2986) and [RFC 2985, PKCS #9](https://www.rfc-editor.org/info/rfc2985) (`extensionRequest`)
- [RFC 5652, CMS](https://www.rfc-editor.org/info/rfc5652)
- [RFC 2247, domains in distinguished names](https://www.rfc-editor.org/info/rfc2247), and [RFC 4519](https://www.rfc-editor.org/info/rfc4519), which now defines `domainComponent`
- [RFC 5612, the enterprise number for documentation](https://www.rfc-editor.org/info/rfc5612)
- [SPIFFE, X.509-SVID](https://github.com/spiffe/spiffe/blob/main/standards/X509-SVID.md)
- [The realm's certificate authority: design note](../design/realm-certificate-authority.md)
