<!-- SPDX-FileCopyrightText: 2026 Nicole Roy -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# 0069. The cryptography libraries: RustCrypto and dalek

- **Status:** Accepted
- **Date:** 2026-11-26, updated 2026-12-19

## Context

[0003](0003-hybrid-post-quantum-cryptography.md) fixes the algorithms. Key exchange is X25519 with ML-KEM-768 (rule 1). Signatures are a composite of RSA-3072 and ML-DSA-65 (rule 2). ASPIS's own hashes are SHA-3 (rule 3), and bulk encryption is ChaCha20-Poly1305, or AES-256-GCM where hardware AES exists (rule 4). Rule 4 also admits the ciphers a standard protocol mandates for keys derived from public values: QUIC v1's AES-128-GCM for Initial packets and the Retry tag, and AES-128 header protection for Initial packets (RFC 9001, sections 5.2, 5.4 and 5.8). [0020](0020-realm-certificate-authority.md) makes the composite `id-MLDSA65-RSA3072-PSS-SHA512` of RFC 10073 (rule 2), and TLS 1.3's key schedule keeps SHA-256 or SHA-384 (rule 3). 0003, rule 7 left the libraries to the design session. The [design backlog's D33](../design/design-backlog.md#m3-node-user-space-and-the-entropy-gate) asks for them, judged on `no_std` fit and on license ([0008](0008-mpl-2.0-license.md), rule 4). C08 wraps them ([build plan](../design/build-plan.md)).

Two families supply every primitive, with one exception (rule 1). This survey is of 2026-11-26, with RSA's crates added on 2026-12-19:

- **RustCrypto, with dalek for Curve25519.**
  - The crates are `ml-kem` 0.3, `ml-dsa` 0.1, `sha2` 0.11, `sha3` 0.12, `shake` 0.1 (SHAKE256, which left `sha3` at 0.12), `hmac` 0.13, `hkdf` 0.13, `chacha20poly1305` 0.11 and `aes-gcm` 0.11, with `x25519-dalek` 3.0, `ed25519-dalek` 3.0 and `curve25519-dalek` 5.0. The AEAD crates are built on `chacha20` 0.10 and `aes` 0.9, which also give the raw ChaCha20 function and the AES block cipher. RSA joined on 2026-12-19, with the composite's change: `rsa` 0.10.0, `crypto-bigint` 0.7.12 and `crypto-primes` 0.7.2.
  - They build `no_std` for `aarch64-unknown-none` on the pinned toolchain ([0035](0035-toolchain-image-linkage-and-esp-layout.md), rule 1), with 49 third-party crates in the tree, RSA's among them, counting the crates that are built, build dependencies included. Licenses are MIT OR Apache-2.0, and BSD-3-Clause for dalek.
  - RustSec lists one advisory since 2025 against the crates first surveyed: a timing leak in `ml-dsa`'s decomposition, fixed before 0.1.0 (RUSTSEC-2025-0144). It lists three in 2026 against crates they depend on: `cmov` (RUSTSEC-2026-0003, ARM32 only), `keccak` (RUSTSEC-2026-0012, an opt-in ARMv8 assembly backend) and `ctutils` (RUSTSEC-2026-0385, masks and comparisons that weren't constant-time). `rsa`'s Marvin timing leak (RUSTSEC-2023-0071) is fixed from 0.10.0, and a timing leak in `crypto-bigint` (RUSTSEC-2026-0387) from 0.7.6. The pinned versions have every fix.
  - They share the `digest`, `signature`, `kem` and `aead` traits with RustCrypto's DER, X.509 and PKCS crates. `rustls-rustcrypto`, still a pre-release, builds a rustls crypto provider on them.
  - None of them is formally verified. `rsa` and `crypto-bigint` were audited before rewrites that their READMEs call significant. No audit covers their pinned versions. `crypto-primes`' README mentions none.
- **Cryspen's libcrux.**
  - Its ML-KEM is formally verified with hax and F*. Its SHA-2, HMAC, HKDF, ChaCha20-Poly1305, X25519, Ed25519 and RSA-PSS are translated from HACL*.
  - Every crate is at 0.0.x and licensed Apache-2.0 only. They build `no_std` for the same target.
  - RustSec lists about twenty advisories against its crates in 2026, and one in December 2025. Two affect only aarch64, ASPIS's one architecture: wrong results from an unverified NEON fallback (RUSTSEC-2025-0133, December 2025), and wrong results from its constant-time select and swap (RUSTSEC-2026-0212). A third, against its AES-GCM, is a tag check that wasn't constant-time (RUSTSEC-2026-0211).

No crate in either family implements RFC 10073's composite.

Claude drafted this record from the project owner's choice of 2026-11-26.

## Decision

1. **RustCrypto and dalek supply every primitive.**
   - The workspace pins one version of each crate: `sha2`, `sha3`, `shake`, `hmac`, `hkdf`, `chacha20poly1305`, `aes-gcm`, `chacha20`, `aes`, `ml-kem`, `ml-dsa`, `x25519-dalek`, `ed25519-dalek`, `curve25519-dalek`, `rsa`, `crypto-bigint` and `crypto-primes`, with `zeroize` and `subtle` for rule 5. `rsa` and `crypto-primes` are pinned exactly: signing relies on `rsa` asking its generator for the salt first (rule 4), and a seed's key on `crypto-primes` accepting the same primes (rule 3).
   - Each is built with its default features off. None may pull in `std`, `getrandom` or any other source of randomness.
   - A new primitive comes from the same families unless a record says otherwise. `crypto-primes` is an exception: it is `entropyxyz`'s, not RustCrypto's. `rsa` depends on it, and rule 3's search uses it directly.
2. **One crate wraps them.**
   - `crates/crypto` (`aspis-crypto`) is `#![no_std]` and `#![forbid(unsafe_code)]`. Its `composite` family needs `alloc`, because `rsa` can't be built without it, so a program that signs or verifies a composite needs a heap. The other families don't. It is the only ASPIS crate that depends on the primitive crates, except that the boot stub and `crates/initfs` take SHA-512 from the workspace's `sha2` pin for the initial image's digests ([0037](0037-initial-image-format-and-contents.md)), and xtask takes SHA-256 from it to check the TLC jar's checksum. The IDL compiler, and xtask for the kernel's build ID ([0061](0061-debugging.md), rule 2), take SHA3-256 from it.
   - Each family of primitives is a cargo feature, so a user builds only what it takes. The IDL compiler and xtask build `sha3` alone. Every family is a default feature except `quic`, below.
   - A third-party protocol stack that takes a crypto provider, as rustls does, gets one built on `aspis-crypto`. The stack itself is D65's.
   - **The hybrid key exchange.** `aspis-crypto` implements TLS 1.3's group `X25519MLKEM768` (RFC 10024) from its X25519 and ML-KEM-768 wrappers, behind the default `hybrid` feature. It decodes and checks the client's and the server's shares, and returns the 64-byte shared secret, ML-KEM's secret followed by X25519's (section 4.3). C29's TLS stack uses it rather than joining the halves itself. The hybrid gives out no component secret on its own. X25519 is crate-private, because its secret alone has no post-quantum half: only the hybrid uses it, with the fuzz entry points and the known-answer tests. ML-KEM-768 keeps a public module. The 64-byte secret is safe only as the (EC)DHE input to TLS 1.3's key schedule, which binds it to the transcript (RFC 10024, section 6). Another protocol needs its own combiner.
   - **QUIC's fixed ciphers.** `aspis-crypto` also wraps AES-128-GCM, and RFC 9001's header-protection masks: AES-128 and AES-256 in ECB mode, and the raw ChaCha20 function (section 5.4). C29's QUIC needs them, and this rule leaves it nowhere else to get them. AES-128-GCM and the AES-128 mask are documented for [0003](0003-hybrid-post-quantum-cryptography.md), rule 4's use alone: QUIC v1's Initial packets and Retry tag, whose keys come from public values. All of them sit behind the `quic` feature, which no default includes. AES-128 is reachable only through it: a crate that doesn't name `quic` can't reach AES-128 when it is built on its own. Cargo unifies features across a build, so a crate built beside one that names `quic` can see AES-128 too. So `cargo xtask lint` fails if a manifest outside its list of QUIC users turns `quic` on. The list holds the fuzz harness's manifest (`fuzz/gate/Cargo.toml`), which builds `aspis-crypto` with `quic` for the fuzz targets and the differential (rule 8); C29's QUIC joins it when it needs the feature.
   - **RSA is crate-private**, like X25519, and has no feature of its own. Only the composite uses it, with the fuzz entry points and the known-answer tests. C28 and C37 add a standalone verifier if they need one, with keys that no composite uses.
   - **HMAC_DRBG is public**, in the `sha2` family. The entropy service and the processes' child generators use it ([0021](0021-entropy-before-keys.md), rules 7 and 8), and so does rule 3's search. It expands a seed the caller gives it, and is no source of randomness.
   - No cryptography runs in the kernel ([0003](0003-hybrid-post-quantum-cryptography.md), rule 6). The kernel doesn't depend on `aspis-crypto`.
3. **Randomness is an input.** Nothing in `aspis-crypto` draws randomness of its own. The entropy service supplies it ([0021](0021-entropy-before-keys.md), rule 1), and the caller passes it in as bytes.
   - **Key generation** takes a seed: 64 bytes (*d* ‖ *z*) for ML-KEM-768, 32 bytes (ξ) for ML-DSA-65, 32 bytes for X25519, and 48 bytes for RSA-3072. The RSA seed starts an HMAC_DRBG with SHA-512 ([0021](0021-entropy-before-keys.md), rule 8). It supplies the candidates of FIPS 186-5's search for probable primes (appendix A.1.3), with four Miller-Rabin rounds each. The search can fail. The same seed always gives the same key, but the key is stored, never the seed. A composite key takes 80 bytes, ξ and the RSA seed, and generation refuses them if either part is all zero, so an unchecked read of the entropy service can't make a key that anyone could make again. `rsa`'s own key generation isn't used, because it doesn't follow that appendix.
   - **The RSA search isn't constant time.** The primes it accepts pass through variable-time code, so timing it, or sharing a core with it, could tell another program something about them. So it runs only where no program outside the trusted servers can do either, and ahead of need, so that no request waits for it. C25 decides how. For the keys of program instances, that rests on D58's direction, which is final when C25 builds the key service ([design backlog](../design/design-backlog.md#m4-a-founding-node-with-an-identity)). A leak would weaken the RSA half alone.
   - **Encapsulation** takes its 32 random bytes (*m*). **ML-DSA signing** is hedged with 32 random bytes from the caller. **Composite signing** takes 112: ML-DSA's 32, a 32-byte PSS salt, and 48 that seed RSA's blinding.
   - **The hybrid key exchange** takes the same inputs: the client's key takes ML-KEM-768's 64-byte seed and an X25519 secret key, and the server's encapsulation takes *m* and an ephemeral X25519 secret key.
   - **Deterministic signing** exists for known-answer tests only. The composite refuses randomness in which any of the three parts is all zero. An all-zero hedge would select deterministic ML-DSA.
4. **ASPIS implements the composite.** `id-MLDSA65-RSA3072-PSS-SHA512` (OID 1.3.6.1.5.5.7.6.41) follows RFC 10073, sections 2 to 4 and 6:
   - **The message representative** is M′ = Prefix ‖ Label ‖ len(ctx) ‖ ctx ‖ SHA-512(M). The label is `COMPSIG-MLDSA65-RSA3072-PSS-SHA512`, and ctx is at most 255 bytes.
   - **Signing.** ML-DSA-65 signs M′ with the label as its context. RSA signs M′ with RSASSA-PSS: SHA-256, MGF1 with SHA-256, and a 32-byte salt (RFC 10073, section 6.1). SHA-512 is only the pre-hash.
   - **Sizes.** The public key is the ML-DSA key followed by the RSA key in DER, 2,350 bytes. A signature is 3,693 bytes. ASPIS stores the private key as the ML-DSA seed followed by RSA's two primes, 416 bytes. RFC 10073, section 3.1.1 allows another form than its own where keys don't move between products. The RFC's form, with an RSA key in DER, can be made from the primes if one ever must.
   - **Verification** succeeds only if both halves verify.
   - **The components stay inside the composite.** The crate gives out no component key or component signature on its own ([0020](0020-realm-certificate-authority.md), rule 2).
   - **Signature octets identify nothing.** The composite isn't strongly unforgeable (SUF-CMA), even with both halves unbroken. ML-DSA signing is hedged and RSASSA-PSS is salted, so one message has many valid signatures, and the halves of two of them make a third (RFC 10073, section 9.2.2). The signer did sign that message, so authentication isn't affected. But no ASPIS code uses a signature's octets as an identifier, a deduplication key or a replay key, and none relies on a hash that covers them to find or revoke a signed object. A signed object is identified by its content.
   - **Standalone verifiers.** The crate also verifies standalone Ed25519 and ML-DSA-65 signatures, for outside certificates (C28) and tokens (C37). Its Ed25519 signing key is crate-private, for the known-answer tests and the differential (rule 8). The verifiers refuse messages that start with the Prefix (RFC 10073, section 9.4), so a composite's half doesn't verify alone. The cost, which the RFC notes, is that a legitimate message that starts with that string can't be verified.
5. **Inputs from outside are checked where they are decoded.**
   - Every public key, ciphertext and signature is checked for its exact length.
   - An ML-KEM encapsulation key gets FIPS 203's modulus check.
   - Ed25519 verification refuses non-canonical encodings and small-order keys.
   - An RSA public key must be exactly RFC 10073's DER for a 3,072-bit odd modulus and the exponent 65537. An RSA signature must be below the modulus, which verification checks, since it needs the key.
   - X25519 refuses an all-zero shared secret (RFC 7748, section 6.1).
   - The hybrid's key shares get the same checks, as RFC 10024, sections 4.2 and 4.3 require: each share its exact length (1,216 bytes from the client, 1,120 from the server), the client's encapsulation key the modulus check, and each side refuses an all-zero X25519 shared secret.
   - A stored composite private key is loaded together with its public key, and refused if the two don't match. Loading doesn't test RSA's primes, so without this check a corrupted file could load as a different key.
   - Secret keys and shared secrets are zeroized when dropped, and compared in constant time.
   - That clearing covers `aspis-crypto`'s secret types and its own copies. It doesn't reach the libraries' internal stack temporaries, such as ML-DSA's per-signature randomness, HMAC's padded key block, or the copies of a prime that `crypto-primes` leaves there after testing it. A server that holds long-term keys, such as C21's entropy service or C25's key service, relies on its process isolation for those.
   - `rsa` also leaves key material in freed heap memory. Even a key that is dropped leaves a copy of one prime there, which `rsa` 0.10.0 doesn't clear. So a process that holds a composite private key uses a global allocator that clears each block before freeing it (the project owner's choice, 2026-12-19). C25 builds that allocator for ASPIS's own servers.
6. **Algorithms have identifiers.**
   - `aspis-crypto` names each algorithm with an enumeration. Each value maps to its OID where one exists, to its TLS codepoint where one exists (`X25519MLKEM768` is 0x11EC), and to its JOSE name where one exists. A JOSE name is an `alg` or an `enc`, and a name from the other registry is refused.
   - An unknown identifier is refused, never replaced by a default.
   - The composite's private-use TLS codepoint is D65's. Its JOSE name is [0015](0015-jwt-tokens-and-oidc-identity.md), rule 3's, and C37 adds it here.
   - How ASPIS's own records carry an identifier is decided by the chunks that define them, such as C25's key records and C27's signed roots ([0003](0003-hybrid-post-quantum-cryptography.md), rule 5).
   - AES-128-GCM and the header-protection masks have no identifier. QUIC v1 fixes them by its version, so nothing negotiates or records them, and no TLS codepoint may select AES-128-GCM. They exist only with the `quic` feature (rule 2).
7. **Known-answer tests come from the standards.**
   - The vectors are FIPS 180-4's and FIPS 202's examples, and those of RFC 4231 (HMAC), RFC 5869 (HKDF), RFC 7748 (X25519), RFC 8032 (Ed25519) and RFC 8439 (ChaCha20-Poly1305).
   - AES-256-GCM and AES-128-GCM use the test cases of the GCM specification. ML-KEM-768 and ML-DSA-65 use NIST's ACVP vectors, and the composite uses RFC 10073, Appendix E. RSASSA-PSS uses Project Wycheproof's vectors, because NIST's samples have none with these parameters, and Appendix E's RSA signatures with the salts recovered from them. HMAC_DRBG uses NIST's ACVP vectors.
   - QUIC's packet protection and header-protection masks use RFC 9001, Appendix A, and the AES masks also FIPS 197's examples (as updated in 2023).
   - RFC 10024 publishes no test vectors. The hybrid is tested by composition: with fixed inputs from the ACVP ML-KEM-768 and RFC 7748 vectors, its shares and secret must equal the concatenations of the components' outputs.
   - The AES-128-GCM cases and QUIC's vectors run with the `quic` feature. The tests run with and without it.
   - Each vector file keeps its source's notice ([0033](0033-contributions-docs-license-and-notice-years.md), rule 3).
8. **libcrux is the differential oracle.**
   - The fuzz workspace compares `aspis-crypto` with libcrux on the same seeds and inputs, for every primitive libcrux has. It builds `aspis-crypto` with the `quic` feature, so AES-128-GCM and the AES masks are compared too. Without `quic`, the fuzz entries keep their selectors' numbers and skip AES-128-GCM and the masks. libcrux has no public raw ChaCha20 function, so `aspis-crypto`'s own tests check the ChaCha20 header-protection mask against RFC 8439's block function. libcrux has no RSA key generation, so the differential can't check rule 3's search. `aspis-crypto`'s tests pin the keys it gives for two seeds. On 2026-12-19 a separate implementation of the search, in Python, gave the same two keys (`crates/crypto/tests/data/README.md` says how).
   - libcrux stays out of the product lock file, the images and the SBOM ([0068](0068-the-fuzzing-and-differential-testing-gate.md), rule 3).
   - The decoders of rule 5, the hybrid's key shares among them, are trust-boundary parsers, fuzzed through `aspis-crypto`'s entry points ([0068](0068-the-fuzzing-and-differential-testing-gate.md), rule 4).

## Consequences

- **D33 is settled.** Which crates supply DER, JOSE, JSON, TLS, QUIC and TOML stay with the chunks that use them ([call-language L39](../design/call-language.md#l39-third-party-parsers)). The TLS and QUIC stack stays with D65.
- **The ML crates are young.** `ml-kem` is at 0.3 and `ml-dsa` at 0.1, so their interfaces may change. `aspis-crypto` keeps any change in one place, and every bump reruns the vectors and the differential tests.
- **Nothing in the product is formally verified.** Two things limit the risk: the hybrid holds while either half does ([0003](0003-hybrid-post-quantum-cryptography.md)), though the key exchange's classical half may be the weaker one (0003, Consequences), and libcrux's verified ML-KEM checks RustCrypto's on every fuzz run.
- **Later chunks call `aspis-crypto`, not the traits.** RustCrypto's DER, X.509 and PKCS crates take the same `digest` and `signature` traits as its primitives, but `aspis-crypto` exposes none of them: its types are its own, with their own methods. C28 and C37 may use the format crates to parse and encode, and call `aspis-crypto` for every cryptographic operation. If one of them needs a trait, such as `signature::Verifier`, `aspis-crypto` implements it on its own types; no other crate depends on the primitive crates (rule 2). A rustls provider, if D65 picks rustls, implements rustls's own traits on `aspis-crypto`, so it needs no second implementation.
- **`rsa` is young and unaudited in its current form.** It is pinned and fuzzed, and libcrux checks it. Before C25 mints the first genesis key, its releases, advisories and audits are checked again.
- **RSA key generation is slow, and frequent.** Its time on the Pi 4 is unmeasured. It runs at first boot, several times in a realm's ceremony, at every certificate renewal, and for each program instance's key unless D58 decides otherwise.
- **Speed on the Pi 4 is unmeasured.** C29 measures the cost of a handshake.

## References

- [0003](0003-hybrid-post-quantum-cryptography.md), [0008](0008-mpl-2.0-license.md), [0015](0015-jwt-tokens-and-oidc-identity.md), [0020](0020-realm-certificate-authority.md), [0021](0021-entropy-before-keys.md), [0037](0037-initial-image-format-and-contents.md), [0068](0068-the-fuzzing-and-differential-testing-gate.md)
- [RFC 10073, Composite ML-DSA for use in X.509](https://www.rfc-editor.org/rfc/rfc10073)
- [RFC 10024, PQ/T hybrid key agreement for TLS 1.3](https://www.rfc-editor.org/rfc/rfc10024)
- [RFC 9001, Using TLS to Secure QUIC](https://www.rfc-editor.org/rfc/rfc9001)
- [FIPS 203, ML-KEM](https://csrc.nist.gov/pubs/fips/203/final); [FIPS 204, ML-DSA](https://csrc.nist.gov/pubs/fips/204/final); [FIPS 186-5, Digital Signature Standard](https://csrc.nist.gov/pubs/fips/186-5/final), appendix A.1.3
- [RustCrypto](https://github.com/RustCrypto); [dalek-cryptography](https://github.com/dalek-cryptography); [libcrux](https://github.com/cryspen/libcrux); [`crypto-primes`](https://github.com/entropyxyz/crypto-primes)
- [Project Wycheproof](https://github.com/C2SP/wycheproof)
- [RustSec advisory database](https://rustsec.org/)
