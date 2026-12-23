// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! ASPIS's cryptographic primitives (ADR 0069).
//!
//! RustCrypto's and dalek's crates supply every primitive, with
//! `crypto-primes` for RSA's key search (rule 1). This crate wraps them,
//! and it is the only ASPIS crate that uses them, apart from SHA-512 in
//! the boot stub and initfs and SHA-256 in xtask (rule 2). It is `no_std`
//! and forbids `unsafe`. It allocates only with its `alloc` feature, which
//! `composite` and `argon2`, default families, turn on.
//!
//! Each family is a cargo feature, so a user builds only what it takes:
//!
//! - `sha3`: [`hash::sha3_256`] and [`hash::shake256`] (FIPS 202), for
//!   ASPIS's own hashes (ADR 0003, rule 3) and the IDL lock;
//! - `sha2`: [`hash::sha256`], [`hash::sha384`] and [`hash::sha512`]
//!   (FIPS 180-4), HMAC and HKDF ([`mac`]), for TLS 1.3's key schedule
//!   (ADR 0020, rule 3), and HMAC_DRBG with SHA-512 ([`drbg`]), for the
//!   entropy service (ADR 0021, rules 7 and 8);
//! - `aead`: ChaCha20-Poly1305 and AES-256-GCM ([`aead`]), the bulk
//!   ciphers of ADR 0003, rule 4;
//! - `quic`, which needs `aead`: QUIC v1's fixed ciphers, AES-128-GCM
//!   (`aead::Aes128GcmKey`) and the header-protection masks (`quic`, RFC
//!   9001, section 5.4). ADR 0003, rule 4 admits AES-128 only for QUIC
//!   v1's Initial packets and Retry tags, whose keys come from public
//!   values;
//! - `outside`: what a client needs to ask servers outside the realm for
//!   the time (`outside`): AES-SIV-CMAC (RFC 5297), the verification of
//!   RSA signatures with SHA-256, and X25519 as a group of its own. None
//!   of it may protect anything of the realm;
//! - `x25519` and `ml-kem`: X25519 (RFC 7748) and ML-KEM-768 ([`ml_kem`],
//!   FIPS 203), the halves of the hybrid key exchange (ADR 0003, rule 1).
//!   X25519 is crate-private: only the hybrid and X-Wing use it, and
//!   `outside`'s own type (ADR 0069, rule 2);
//! - `hybrid`, which needs `x25519` and `ml-kem`: the hybrid itself, TLS
//!   1.3's group X25519MLKEM768 ([`hybrid`], RFC 10024), with its shares,
//!   their checks and the 64-octet shared secret;
//! - `ed25519` and `ml-dsa`: verification of standalone Ed25519
//!   ([`ed25519`], RFC 8032) and ML-DSA-65 ([`ml_dsa`], FIPS 204)
//!   signatures. Their signing keys are crate-private: ASPIS's own
//!   signatures are the composite, which signs with ML-DSA-65, and nothing
//!   signs with Ed25519 (ADR 0020, rule 2);
//! - `composite`: ASPIS's signature, `id-MLDSA65-RSA3072-PSS-SHA512`
//!   ([`composite`], RFC 10073; ADR 0003, rule 2; ADR 0020, rule 2). It
//!   needs `ml-dsa` and `sha2`, and holds RSA-3072, which signs and is
//!   crate-private (ADR 0069, rule 2). It also needs
//!   `alloc`, since rsa can't be built without it, so a program that signs
//!   or verifies a composite needs a heap;
//! - `argon2`: Argon2id ([`argon2`], RFC 9106), which turns a passphrase
//!   into a key. It needs `alloc`, for the memory that a guess must cost;
//! - `sealed`, which needs `x25519`, `ml-kem` and `sha3`: X-Wing
//!   ([`xwing`]), which seals a key to a public key outside TLS. It joins the
//!   pair of ADR 0003, rule 1 with a combiner of its own, as ADR 0069, rule 2
//!   asks of a protocol other than TLS.
//!
//! Every family is a default feature but `quic` and `outside`. AES-128 is
//! reachable only through those two: through `quic` for keys that come
//! from public values, and through `outside` inside AES-SIV-CMAC-256. A
//! crate that names neither can't reach it when built on its own; cargo
//! unifies features across a build, so `cargo xtask lint` keeps each of
//! the two to the manifests it lists for it (rule 2).
//!
//! Three modules are built whatever the families: [`algorithm`], the
//! algorithms' identifiers (rule 6), [`fuzz`], the entry points C71's
//! fuzz targets wrap, with the seam for the differential oracle (rule 8),
//! and [`stack`], which overwrites the stack that work with a key used.
//!
//! The rules every module keeps:
//!
//! - **Randomness is an input** (rule 3). Nothing here draws randomness.
//!   Every key, seed, nonce, salt and hedge comes from the caller as
//!   bytes, and the caller takes it from the entropy service (ADR 0021,
//!   rule 1). [`drbg`] only expands a seed the caller gives it.
//! - **Outside input is checked where it is decoded** (rule 5). Every
//!   decoder takes octets and checks their exact length first.
//! - **Secrets are cleared and compared in constant time** (rule 5).
//!   Secret types are neither `Clone` nor `Copy`, clear themselves on drop,
//!   and print `..` in place of their bytes. Those that can be compared
//!   implement [`subtle::ConstantTimeEq`], and their `==` goes through it.
//!   The clearing covers this crate's types and its own copies, not the
//!   libraries' internal stack temporaries (such as ML-DSA's per-signature
//!   randomness or HMAC's padded key): a server that holds long-term keys
//!   relies on its process isolation for those. [`argon2`] is the
//!   exception, and overwrites the stack it used. A program without that
//!   isolation does the same for the rest with [`stack::wiped`], as
//!   `aspis-seal` does for the boot stub. Nor does it cover rsa's
//!   heap memory: rsa leaves key material in blocks it has freed, and even
//!   a dropped key leaves a copy of one prime there. Every process that
//!   holds an RSA private key therefore clears memory as it frees it, with
//!   `aspis-rt`'s allocator (`aspis_rt::heap`).
//! - **Errors carry no data** ([`Error`]), so nothing secret leaks through
//!   one.
//!
//! The design is in docs/decisions/0069-cryptography-libraries.md.

#![no_std]
#![forbid(unsafe_code)]

#[cfg(feature = "alloc")]
extern crate alloc;
// The unit tests run on the host, with std.
#[cfg(test)]
extern crate std;

mod error;
mod secret;

#[cfg(feature = "aead")]
pub mod aead;
pub mod algorithm;
#[cfg(feature = "argon2")]
pub mod argon2;
#[cfg(feature = "composite")]
pub mod composite;
#[cfg(feature = "sha2")]
pub mod drbg;
#[cfg(feature = "ed25519")]
pub mod ed25519;
pub mod fuzz;
#[cfg(any(feature = "sha3", feature = "sha2"))]
pub mod hash;
#[cfg(feature = "hybrid")]
pub mod hybrid;
#[cfg(feature = "sha2")]
pub mod mac;
#[cfg(feature = "ml-dsa")]
pub mod ml_dsa;
#[cfg(feature = "ml-kem")]
pub mod ml_kem;
#[cfg(feature = "outside")]
pub mod outside;
#[cfg(feature = "quic")]
pub mod quic;
#[cfg(feature = "ml-dsa")]
mod rng;
#[cfg(feature = "composite")]
pub(crate) mod rsa;
pub mod stack;
#[cfg(feature = "x25519")]
pub(crate) mod x25519;
#[cfg(feature = "sealed")]
pub mod xwing;

// Known-answer tests that need the crate-private signing keys, RSA or
// X25519, the libraries' expanded key forms, which the public API never
// takes, or the DRBG's counter.
#[cfg(all(
    test,
    any(
        feature = "x25519",
        feature = "ed25519",
        feature = "ml-dsa",
        feature = "ml-kem",
        feature = "sha2",
        feature = "argon2"
    )
))]
mod kat;

/// The prefix of every composite message representative, the ASCII string
/// "CompositeAlgorithmSignatures2025" (RFC 10073, section 2.2). The
/// standalone Ed25519 and ML-DSA-65 verifiers refuse messages that start
/// with it, so no such half of a composite signature can be split off and
/// verified alone (RFC 10073, section 9.4; ADR 0020, rule 2).
#[cfg(any(feature = "ed25519", feature = "ml-dsa"))]
pub(crate) const COMPOSITE_PREFIX: &[u8; 32] = b"CompositeAlgorithmSignatures2025";

pub use error::Error;
pub use secret::SharedSecret;
/// A buffer cleared on drop, for key octets handed to the caller.
pub use zeroize::Zeroizing;
