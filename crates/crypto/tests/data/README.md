<!-- SPDX-FileCopyrightText: 2026 Nicole Roy -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# aspis-crypto's known-answer vectors

*2026-11-26, updated 2026-12-22. The vectors of [ADR 0069](../../../../docs/decisions/0069-cryptography-libraries.md), rule 7, and where each comes from.*

Each file here holds test vectors copied from a standard, or from a project that publishes them, except `argon2id-openssl.json`, whose tags were made for this repository. The values are unchanged. The RFCs' are written as lowercase hex, without the spaces and line breaks of the source. RFC 10073's Appendix E is the exception: it is JSON with base64 values, kept as published without its line breaks. The files of `acvp/` and `wycheproof/` keep their publishers' form. Each file keeps its source's notice ([0033](../../../../docs/decisions/0033-contributions-docs-license-and-notice-years.md), rule 3), recorded in `REUSE.toml`, and its source's legends are repeated below.

The RFCs' files share one shape, close to NIST ACVP's: `{"source": "...", "tests": [{"tcId": "...", ...}]}`. Each field takes the RFC's own name. `rfc10073.json` keeps its two appendices apart, and `rfc9001.json` adds two fields beside its tests, as described below.

The tests read the files with the JSON reader in `../common/json.rs`.

Some vectors aren't kept here:

- The FIPS 180-4 and FIPS 202 examples are constants in `../hash.rs`. They are works of the US government, with no notice.
- The GCM specification's test cases are constants in `../aead.rs`. The specification states no license or notice.
- FIPS 197's AES example vectors are constants in `../quic.rs`. They are a work of the US government, with no notice.
- RFC 10024 (`X25519MLKEM768`) publishes no test vectors. `../hybrid.rs` tests the hybrid by composition, from the ML-KEM-768 and X25519 vectors here.
- The two pinned RSA-3072 keys are constants in `../../src/fuzz.rs`. They are ASPIS's own, and "The pinned RSA keys" below says how they were checked.

## `rfc4231.json`: HMAC-SHA-256, -384 and -512

- **Source:** RFC 4231, "Identifiers and Test Vectors for HMAC-SHA-224, HMAC-SHA-256, HMAC-SHA-384, and HMAC-SHA-512", M. Nystrom, December 2005, section 4, test cases 1 to 7. The HMAC-SHA-224 values are left out. The RFC says: "The test vectors provided in this document may be used for conformance testing."
- **Kept as published:** test case 5 gives only the first 128 bits of each tag, and the file marks it with `"truncatedTo": 16`.
- **License:** `LicenseRef-IETF-BCP78`. The RFC predates the IETF Trust's Legal Provisions.
- **The RFC's notice:**

  > Copyright (C) The Internet Society (2005).
  >
  > This document is subject to the rights, licenses and restrictions contained in BCP 78, and except as set forth therein, the authors retain all their rights.
  >
  > This document and the information contained herein are provided on an "AS IS" basis and THE CONTRIBUTOR, THE ORGANIZATION HE/SHE REPRESENTS OR IS SPONSORED BY (IF ANY), THE INTERNET SOCIETY AND THE INTERNET ENGINEERING TASK FORCE DISCLAIM ALL WARRANTIES, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO ANY WARRANTY THAT THE USE OF THE INFORMATION HEREIN WILL NOT INFRINGE ANY RIGHTS OR ANY IMPLIED WARRANTIES OF MERCHANTABILITY OR FITNESS FOR A PARTICULAR PURPOSE.

## `rfc5297.json`: AES-SIV

- **Source:** RFC 5297, "Synthetic Initialization Vector (SIV) Authenticated Encryption Using the Advanced Encryption Standard (AES)", D. Harkins, October 2008, Appendix A: the inputs and the output of A.1 and A.2. The values in between are left out. A.1 has one associated data and no nonce. A.2 has two and a nonce, and shows that the nonce is the last of them.
- **License:** `LicenseRef-IETF-BCP78`, as for RFC 4231. The RFC predates the IETF Trust's Legal Provisions, which are of November 2008.
- **The RFC's notice:**

  > Copyright (C) The IETF Trust (2008).
  >
  > This document is subject to the rights, licenses and restrictions contained in BCP 78, and except as set forth therein, the authors retain all their rights.
  >
  > This document and the information contained herein are provided on an "AS IS" basis and THE CONTRIBUTOR, THE ORGANIZATION HE/SHE REPRESENTS OR IS SPONSORED BY (IF ANY), THE INTERNET SOCIETY, THE IETF TRUST AND THE INTERNET ENGINEERING TASK FORCE DISCLAIM ALL WARRANTIES, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO ANY WARRANTY THAT THE USE OF THE INFORMATION HEREIN WILL NOT INFRINGE ANY RIGHTS OR ANY IMPLIED WARRANTIES OF MERCHANTABILITY OR FITNESS FOR A PARTICULAR PURPOSE.

## `rfc5869.json`: HKDF-SHA-256

- **Source:** RFC 5869, "HMAC-based Extract-and-Expand Key Derivation Function (HKDF)", H. Krawczyk and P. Eronen, May 2010, an IETF Stream document, Appendix A.1 to A.3. Test cases 4 to 7 use SHA-1 and are left out.
- **License:** `BSD-3-Clause`. The vectors are Code Components ("tables of values", in the IETF Trust's list), under the Revised BSD License of the Legal Provisions, Section 4. The RFC calls it the "Simplified BSD License"; the Trust corrected that name on 2021-09-21, and says the license text was always the Revised BSD License.
- **The RFC's notice:**

  > Copyright (c) 2010 IETF Trust and the persons identified as the document authors. All rights reserved.
  >
  > This document is subject to BCP 78 and the IETF Trust's Legal Provisions Relating to IETF Documents (http://trustee.ietf.org/license-info) in effect on the date of publication of this document. Please review these documents carefully, as they describe your rights and restrictions with respect to this document. Code Components extracted from this document must include Simplified BSD License text as described in Section 4.e of the Trust Legal Provisions and are provided without warranty as described in the Simplified BSD License.

## `rfc8439.json`: ChaCha20-Poly1305

- **Source:** RFC 8439, "ChaCha20 and Poly1305 for IETF Protocols", Y. Nir and A. Langley, June 2018, an IRTF Stream document: section 2.8.2 (the AEAD test vector) and Appendix A.5 (the decryption example). The nonce of section 2.8.2 is its 32-bit fixed-common part followed by its IV.
- **License:** `LicenseRef-IETF-BCP78`. The Legal Provisions' Code Components license doesn't apply to the IRTF Stream (Section 8.g). For the IRTF Stream, Section 8.c.iii lifts the IETF Standards Process limit from Section 3.a's grant, which covers copying in whole or in part, and says Section 3.c doesn't apply.
- **The RFC's notice:**

  > Copyright (c) 2018 IETF Trust and the persons identified as the document authors. All rights reserved.
  >
  > This document is subject to BCP 78 and the IETF Trust's Legal Provisions Relating to IETF Documents (https://trustee.ietf.org/license-info) in effect on the date of publication of this document. Please review these documents carefully, as they describe your rights and restrictions with respect to this document.

## `rfc7748.json`: X25519

- **Source:** RFC 7748, "Elliptic Curves for Security", A. Langley, M. Hamburg and S. Turner, January 2016, an IRTF Stream document: section 5.2 (the two X25519 test vectors, and the iterated results after one, 1,000 and 1,000,000 iterations) and section 6.1 (the Diffie-Hellman test vector). The X448 values are left out.
- **Not run per change:** the result after 1,000,000 iterations is kept, but the tests run only the first two counts, which take a fraction of a second.
- **License:** `LicenseRef-IETF-BCP78`, as for RFC 8439.
- **The RFC's notice:**

  > Copyright (c) 2016 IETF Trust and the persons identified as the document authors. All rights reserved.
  >
  > This document is subject to BCP 78 and the IETF Trust's Legal Provisions Relating to IETF Documents (http://trustee.ietf.org/license-info) in effect on the date of publication of this document. Please review these documents carefully, as they describe your rights and restrictions with respect to this document.

## `rfc8032.json`: Ed25519

- **Source:** RFC 8032, "Edwards-Curve Digital Signature Algorithm (EdDSA)", S. Josefsson and I. Liusvaara, January 2017, an IRTF Stream document, section 7.1: TEST 1, 2, 3, 1024 and SHA(abc). The RFC's `SECRET KEY` is the 32-octet seed of section 5.1.5.
- **License:** `LicenseRef-IETF-BCP78`, as for RFC 8439.
- **The RFC's notice:**

  > Copyright (c) 2017 IETF Trust and the persons identified as the document authors. All rights reserved.
  >
  > This document is subject to BCP 78 and the IETF Trust's Legal Provisions Relating to IETF Documents (http://trustee.ietf.org/license-info) in effect on the date of publication of this document. Please review these documents carefully, as they describe your rights and restrictions with respect to this document.

## `rfc10073.json`: composite signatures

- **Source:** RFC 10073, "Composite Module-Lattice-Based Digital Signature Algorithm (ML-DSA) for Use in X.509 Public Key Infrastructure", M. Ounsworth, J. Gray, M. Pala, J. Klaußner and S. Fluhrer, November 2026, an IETF Stream document.
  - `appendixD`: Appendix D's two message-representative examples, which are for `id-MLDSA65-ECDSA-P256-SHA512`. The tests use their pre-hash and the layout after the label. Values are hex, as the RFC prints them.
  - `appendixE`: Appendix E's message `m` and context `ctx`, and the test object whose `tcId` is `id-MLDSA65-RSA3072-PSS-SHA512`, with every field as published, in base64: `pk`, `x5c`, `sk`, `sk_pkcs8`, `s` and `sWithContext`. The other algorithms' objects are left out. The tests verify the certificate in `x5c` without an X.509 parser. `sk_pkcs8` is kept for C28.
- **Added by ASPIS:** RSASSA-PSS is salted, and the RFC doesn't give its signatures' salts. Each can be recovered from the signature with the public key (RFC 8017, section 9.1.2). `../../src/kat.rs` recovers them, compares them with the values it holds, and signs again with them, which gives the published RSA halves octet for octet. ML-DSA's randomness can't be recovered, so that half is tested by verifying.
- **License:** `BSD-3-Clause`. Appendix E is JSON, and Appendix D's examples are tables of values, both Code Components in the IETF Trust's list, under the Revised BSD License of the Legal Provisions, Section 4.
- **The RFC's notice:**

  > Copyright (c) 2026 IETF Trust and the persons identified as the document authors. All rights reserved.
  >
  > This document is subject to BCP 78 and the IETF Trust's Legal Provisions Relating to IETF Documents (https://trustee.ietf.org/license-info) in effect on the date of publication of this document. Please review these documents carefully, as they describe your rights and restrictions with respect to this document. Code Components extracted from this document must include Revised BSD License text as described in Section 4.e of the Trust Legal Provisions and are provided without warranty as described in the Revised BSD License.

## `rfc9001.json`: QUIC's packet protection

- **Source:** RFC 9001, "Using TLS to Secure QUIC", M. Thomson and S. Turner, May 2021, an IETF Stream document.
  - `initialSalt`: section 5.2's salt for QUIC v1's initial secret.
  - `hkdfLabels`: Appendix A.1's HkdfLabel values.
  - `tests`: Appendix A.1's keys with A.2 (the client's Initial packet) and A.3 (the server's), A.4 (the Retry packet) with section 5.8's secret, key and nonce, and A.5 (the ChaCha20-Poly1305 short-header packet).
- **Kept as published:** A.2 gives the CRYPTO frame alone, "plus enough PADDING frames to make a 1162-byte payload". The file keeps the frame as `cryptoFrame` and the length as `payloadLength`, and the tests pad with zero octets, which are PADDING frames. The Destination Connection ID (`dcid` and `odcid`) and the packet numbers are copied from the RFC's text.
- **License:** `BSD-3-Clause`. The vectors are Code Components ("tables of values"), under the Revised BSD License of the Legal Provisions, Section 4, as for RFC 5869.
- **The RFC's notice:**

  > Copyright (c) 2021 IETF Trust and the persons identified as the document authors. All rights reserved.
  >
  > This document is subject to BCP 78 and the IETF Trust's Legal Provisions Relating to IETF Documents (https://trustee.ietf.org/license-info) in effect on the date of publication of this document. Please review these documents carefully, as they describe your rights and restrictions with respect to this document. Code Components extracted from this document must include Simplified BSD License text as described in Section 4.e of the Trust Legal Provisions and are provided without warranty as described in the Simplified BSD License.

## `rfc9106.json`: Argon2id

- **Source:** RFC 9106, "Argon2 Memory-Hard Function for Password Hashing and Proof-of-Work Applications", A. Biryukov, D. Dinu, D. Khovratovich and S. Josefsson, September 2021, an IRTF Stream document, section 5.3. Its inputs are written out in full, as `password`, `salt`, `secret` and `associatedData`. The blocks after each pass are left out. The vector has four lanes, a secret and associated data, which the public API doesn't take, so `../../src/kat.rs` runs it.
- **License:** `LicenseRef-IETF-BCP78`, as for RFC 8439.
- **The RFC's notice:**

  > Copyright (c) 2021 IETF Trust and the persons identified as the document authors. All rights reserved.
  >
  > This document is subject to BCP 78 and the IETF Trust's Legal Provisions Relating to IETF Documents (https://trustee.ietf.org/license-info) in effect on the date of publication of this document. Please review these documents carefully, as they describe your rights and restrictions with respect to this document.

## `argon2id-openssl.json`: Argon2id at our own costs

No standard publishes a vector with one lane and no secret, so these tags come from another implementation: OpenSSL 4.1.0 (23 October 2026), whose Argon2 was written apart from both RustCrypto's and the reference program. They were made on 2026-12-22, each with this command, where the capitals stand for the fields of the test:

```sh
openssl kdf -keylen 32 -kdfopt hexpass:PASSPHRASE -kdfopt hexsalt:SALT \
    -kdfopt memcost:MEMORYKIB -kdfopt iter:PASSES -kdfopt lanes:LANES ARGON2ID
```

- **The first test is the reference program's own.** Its repository (`https://github.com/P-H-C/phc-winner-argon2`, `src/test.c`) publishes the same tag for the passphrase `password`, the salt `somesalt`, 2 passes, 64 MiB and one lane. Its salt has 8 octets, so `../../src/kat.rs` runs it.
- **The last is the cost of a node's passphrase:** 256 MiB and 3 passes.
- **License:** `MPL-2.0`. The inputs are ours, and a program's output carries no notice of its authors.

## `xwing-11.json`: X-Wing

- **Source:** draft-connolly-cfrg-xwing-kem-11, "X-Wing: general-purpose hybrid post-quantum KEM", D. Connolly, P. Schwabe and B. E. Westerbaan, 23 September 2026, Appendix C: all three test vectors. **It is a draft**, submitted to the Independent Submission stream, a work in progress and not an RFC. When it becomes one, compare the vectors, and rename this file.
- **Kept as published:** `seed` and `sk` are the same 32 octets in each vector, since an X-Wing secret key is its seed.
- **License:** `LicenseRef-IETF-BCP78`. The draft's notice has no sentence on Code Components, which the Revised BSD License would cover.
- **The draft's notice:**

  > Copyright (c) 2026 IETF Trust and the persons identified as the document authors. All rights reserved.
  >
  > This document is subject to BCP 78 and the IETF Trust's Legal Provisions Relating to IETF Documents (https://trustee.ietf.org/license-info) in effect on the date of publication of this document. Please review these documents carefully, as they describe your rights and restrictions with respect to this document.

## `wycheproof/`: RSA signatures and AES-SIV

All are for SHA-256. The 3,072-bit PSS file has the parameters that RFC 10073 gives the composite's RSA half (section 6.1). The others, and that one again, are for the feature `outside`.

| File | What it holds | SHA-256 |
|---|---|---|
| `aead_aes_siv_cmac.json` | AES-SIV-CMAC with one associated data and a nonce, with keys of 256, 384 and 512 bits: 900 cases, 252 of them valid. The tests leave out the 300 with a 384-bit key, which `aspis-crypto` doesn't have | `1932de9a77d4c81815466b6f748351dbe533cfa6b5154cf1112965f709c408f1` |
| `rsa_signature_2048_sha256.json` | RSASSA-PKCS1-v1_5 with a 2,048-bit modulus: 259 cases, 9 of them valid, two of those under keys with the exponent 3, which `aspis-crypto` refuses | `94a917b01ff50fb874cfc05bf29b4af44868d944a6558201cf18380da93fb393` |
| `rsa_signature_3072_sha256.json` | RSASSA-PKCS1-v1_5 with a 3,072-bit modulus: 259 cases, 8 of them valid, one of those under a key with the exponent 3 | `0f5f18cabfaad3e2792e82f7e9882f8999049b456714de924b8a5e202f61ca43` |
| `rsa_signature_4096_sha256.json` | RSASSA-PKCS1-v1_5 with a 4,096-bit modulus: 258 cases, 7 of them valid | `957aca128e30bd02c8982f8ca482d6521d16683f4bbc3f193cdfd4c8f04bc667` |
| `rsa_pss_2048_sha256_mgf1_32.json` | RSASSA-PSS with a 2,048-bit modulus, MGF1 with SHA-256 and a 32-octet salt: 108 cases, 63 of them valid | `7f6efafc160f4816b96cbf1c12188a31051d7e3f001e27505d9edb5f2a0e325c` |
| `rsa_pss_3072_sha256_mgf1_32.json` | RSASSA-PSS with a 3,072-bit modulus, MGF1 with SHA-256 and a 32-octet salt: 108 cases, 63 of them valid | `cca48433e6d1accb57f65b3396c4f4dd93c776467101c3f0948e74c283fd4749` |
| `rsa_pss_4096_sha256_mgf1_32.json` | RSASSA-PSS with a 4,096-bit modulus, MGF1 with SHA-256 and a 32-octet salt: 108 cases, 63 of them valid | `e627cbf5139a01e0a446c4fe15911f6268224fdd3ef4a1eb714b3942b5686410` |

Each PKCS #1 v1.5 file calls one case "acceptable": a signature whose DigestInfo lacks the NULL parameters. `aspis-crypto` refuses it.

- **Source:** Project Wycheproof, `https://github.com/C2SP/wycheproof`, `testvectors_v1/` at commit `cb2308fa39a7451e03405ef4796d62dc9924d82d` (2026-12-14). Each is an unchanged copy, without the `_test` that ends its name there.
- **Why not NIST's:** NIST's ACVP sample vectors have none with the composite's parameters. Their 3,072-bit groups with SHA-256 use an 8-octet salt.
- **License:** `Apache-2.0`. The project's README says: "Copyright 2016-2026 The Wycheproof Authors, offered under the Apache License 2.0."

## The pinned RSA keys

`../../src/fuzz.rs` pins the keys that `aspis-crypto`'s RSA-3072 key search gives for two seeds, the octets 0x0f to 0x3e and the octets 0x49 to 0x78. `../../src/kat.rs` checks that it still does, and the differential signs with them. No standard publishes a vector for this search, and libcrux, the differential oracle, has no RSA key generation. So the search was written a second time, in Python, from FIPS 186-5 (appendices A.1.1, A.1.3 and B.3.1) and NIST SP 800-90A (section 10.1.2) rather than from the Rust, with the same requests to the generator in the same order.

On 2026-12-19 both gave the same *p* and *q* for each seed:

| Seed | *p* | *q* | SHA-256 of *p* ‖ *q*, each of 192 octets, big-endian |
|---|---|---|---|
| 0x0f to 0x3e | candidate 90 | the 69th after it | `2f31c5a94db2a9f17fadef5447119ccec9bf6305db0e005abc8bcaf2b4052976` |
| 0x49 to 0x78 | candidate 42 | the 28th after it | `d8c5069a6aad5eecd16f70f164ba9aef4562b8c9b4b3960e61a2fb9b2cd009d4` |

The Python tested each prime with 40 Miller-Rabin rounds and bases from the operating system, where the Rust uses four rounds and bases from the seed.

## `acvp/`: ML-KEM-768, ML-DSA-65 and HMAC_DRBG

NIST's ACVP vectors, under the NIST Software License. [acvp/README.md](acvp/README.md) names their source and what was changed.
