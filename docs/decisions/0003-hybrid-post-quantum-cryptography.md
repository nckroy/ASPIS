<!-- SPDX-FileCopyrightText: 2026 Nicole Roy -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# 0003. Hybrid post-quantum cryptography

- **Status:** Accepted
- **Date:** 2026-11-24, updated 2026-12-25

## Context

The founding requirement is that RPC between nodes be secured with modern, lattice-based, quantum-resistant cryptography. ML-KEM (FIPS 203) and ML-DSA (FIPS 204) are the lattice standards, final since August 2024 ([research §4.2](../research/aegis-domain-os.md#42-post-quantum-cryptography)). They are young compared with elliptic-curve cryptography, and the Rust implementations are all pre-1.0. A hybrid construction stays secure as long as either of its halves does.

## Decision

1. **Key establishment:** X25519 + ML-KEM-768. Both shared secrets feed the key derivation, so a session stays secret if either half holds.
   - **Public time servers are the exception** ([0088](0088-time-on-a-node-and-between-nodes.md), rule 11, proposed). The hybrid is offered first, and X25519 alone is taken from a server that has nothing else. On 2026-12-22 that was every server on the list. What they send is public, so a recorded exchange is worth nothing later. But whoever is on the path and breaks X25519 while an exchange lasts can set the node's clock, within the limits of 0088, rules 5 and 11.
   - **The tunnel to a hub is an outer layer that has X25519 alone** ([0102](0102-a-tunnel-to-the-realm.md), rules 1 and 2, proposed). Whatever a node says goes through it inside a session with the hybrid, so no content's secrecy rests on the tunnel. Whoever breaks X25519 learns which nodes talk, when and how much, and can disturb them.
2. **Signatures and identity keys:** RSA-3072 + ML-DSA-65 as a composite. A signature is valid only if both halves verify. A node's genesis key ([0001](0001-object-identifiers.md)) is such a composite.
   - **Public time servers are the exception here too** ([0088](0088-time-on-a-node-and-between-nodes.md), rule 11, proposed). Their certificates have RSA signatures alone, some by keys of 2,048 bits, and nothing post-quantum. Whoever is on the path and can break one can set the node's clock, within the same limits. Three servers under two certificate authorities must agree, so one stolen key isn't enough.
   - **A tunnel's key is no identity key.** It is X25519, and names a machine to the tunnel and to nobody else (0102, rule 1).
3. **Hashing and key derivation:** the SHA-3 family (SHA3-256, SHAKE256), for constructs ASPIS defines. Standard protocols keep the hashes they specify: TLS 1.3's key schedule uses SHA-256 or SHA-384, RFC 10073 pre-hashes with SHA-512 ([0020](0020-realm-certificate-authority.md)), and WireGuard uses BLAKE2s (0102).
4. **Bulk encryption:** ChaCha20-Poly1305 by default, because the first board ([0007](0007-initial-hardware-targets.md)) lacks the ARMv8 AES instructions, and ChaCha20 is fast and constant-time in software. AES-256-GCM can be negotiated where hardware AES exists. Every key that protects secrets is 256 bits. Standard protocols keep the ciphers they mandate for keys derived from public values, as rule 3 lets them keep their hashes. QUIC v1 protects its Initial packets and its Retry integrity tag with AES-128-GCM, and the header of an Initial packet with AES-128 (RFC 9001, sections 5.2, 5.4 and 5.8). Those keys come from the connection ID or from the RFC itself, so they guard against corruption, not eavesdropping. Every other packet uses the negotiated suite. WireGuard's cookies use XChaCha20-Poly1305, with a key made from a public one.
   - **Public time servers** put a tag on the time with AES-SIV-CMAC-512, or with AES-SIV-CMAC-256 where a server has nothing else ([0088](0088-time-on-a-node-and-between-nodes.md), rule 11, proposed). The second has the strength of AES-128. Their keys protect no secret, only a public time.
5. **Crypto agility:** every handshake, key record and signature carries algorithm identifiers. Suites can then be added (ML-KEM-1024 and ML-DSA-87 for CNSA 2.0 deployments; FN-DSA or HQC once standardized) or retired (the classical half, once confidence in the lattice schemes is established). WireGuard has no such identifiers and negotiates nothing. So the kind and version of a tunnel are stored beside its key, and a new version is a new protocol (0102, rule 2).
6. **No cryptography in the kernel.** It runs in user-space servers: the network server, a key service, and the storage server, which encrypts its own volume ([0077](0077-the-object-store-and-the-storage-servers.md), rule 10). What the storage server encrypts is its own, with a key that is no other server's. The tunnel server (0102, rule 3, proposed) will do it too, with its own key. **Before the kernel runs, the boot stub does some too:** it derives a key from the disk's passphrase and opens the disk's lock ([0097](0097-a-nodes-keys-and-disk-are-sealed-under-a-passphrase.md)). If the initial image has the key service, it derives the key of the genesis slot from the same passphrase too, and hands it on in a page for that server alone (0097, rule 6). The kernel does none, then or later.
7. **Libraries:** set by [0069](0069-cryptography-libraries.md). RustCrypto and dalek supply the primitives, with one exception for RSA (0069, rule 1), wrapped by one crate, `aspis-crypto`. Cryspen's libcrux checks them, as the fuzz workspace's differential oracle.

## Consequences

- Handshakes are large. An ML-DSA-65 signature (3,309 bytes) exceeds the 1,280-byte IPv6 minimum MTU on its own, so handshakes must fragment. RPC authenticates with TLS 1.3 and composite certificates ([0020](0020-realm-certificate-authority.md), rule 3), so its handshakes carry signatures. Authenticating with key exchange instead (TLS AuthKEM) can be added through crypto agility if it is standardized.
- Each identity has two key pairs, and a handshake costs more computation than a classical one.
- **Security survives a break of either half, but not of both.** A hybrid whose classical half is broken is as strong as its lattice half.
- **The key exchange's classical half may be weaker than its key size suggests.**
  - In December 2026, Anthropic and OpenAI said they had found weaknesses in "some of the cryptography that protects the internet". They said NIST's post-quantum standards aren't affected. As of 2026-12-19, no public primary statement names an algorithm, and none says Ed25519 or X25519 is broken.
  - NSA's advisory of the same month tells its readers to check for elliptic curves other than P-384 and P-521, and for EdDSA. Its older suite, CNSA 1.0, already excluded them.
  - So ASPIS counts on ML-KEM-768 and ML-DSA-65 to hold on their own, and keeps the classical half in case a flaw is found in them. Key exchange doesn't change (rule 1). The composite's classical half became RSA-3072 in place of Ed25519, by the project owner's choice of 2026-12-19 (rule 2). A quantum computer breaks RSA as it breaks elliptic curves, so that half guards against a flaw in ML-DSA-65, not against quantum attacks.
  - Where ASPIS must sign with a classical key alone, the key is RSA of at least 3,072 bits, never an elliptic curve ([0015](0015-jwt-tokens-and-oidc-identity.md), rule 6), and `aspis-crypto` gives out no X25519 secret on its own ([0069](0069-cryptography-libraries.md), rule 2), but for the public time servers, behind the feature `outside`, and for the tunnel, behind the feature `tunnel` (0102, proposed). What outside issuers, users' credentials and the edge's key exchange may use is open: D105, D117 and D137 ([design backlog](../design/design-backlog.md)).

## References

- [Research notes §4.2](../research/aegis-domain-os.md#42-post-quantum-cryptography)
- [FIPS 203, ML-KEM](https://csrc.nist.gov/pubs/fips/203/final)
- [FIPS 204, ML-DSA](https://csrc.nist.gov/pubs/fips/204/final)
- [0069](0069-cryptography-libraries.md), the libraries
- [0077](0077-the-object-store-and-the-storage-servers.md), rule 10, the storage server's encryption
- [Anthropic and OpenAI, joint statement on cryptography](https://www.anthropic.com/news/joint-statement-cryptography), 2026-12-05
- [NSA, Immediate Actions to Push Toward Post-Quantum](https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF), PP-26-4956, version 1.0, December 2026
