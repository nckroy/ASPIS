// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Fuzz support (ADR 0068, rules 3 to 5; ADR 0069, rules 5 and 8;
//! docs/design/call-language.md, "Fuzz entry points", "Differential
//! tests").
//!
//! C71's harness wraps these in libFuzzer targets inside `fuzz/`, its own
//! workspace. Nothing here depends on `arbitrary`, libcrux or any fuzz
//! crate, even behind `cfg(fuzzing)`: a target dependency would still
//! enter the product's `Cargo.lock`, which rule 3 of ADR 0068 keeps free of
//! them. The functions are plain and public, so the crate's replay tests
//! run them under `cargo test` over every vector and over mutations.
//!
//! The entries are the trust-boundary decoders of rule 5, and each checks
//! its properties with `assert!`, so a broken property is a panic:
//!
//! - [`public_key`], [`ciphertext`] and [`signature`] decode keys,
//!   ciphertexts and signatures of any length. An accepted input
//!   re-encodes to itself, and every refusal is one the decoder documents.
//! - [`key_share`] decodes X25519MLKEM768's client and server shares (RFC
//!   10024), of any length, and uses each in the exchange.
//! - [`verify`] decodes a key and a signature and verifies them, with a
//!   context up to 300 octets, so the 255-octet limit is crossed.
//! - [`aead_open`] opens a ciphertext under a fixed key, with
//!   ChaCha20-Poly1305 or AES-256-GCM, and with the `quic` feature also
//!   AES-128-GCM.
//! - [`algorithm`] decodes an OID, a TLS codepoint or a JOSE name.
//! - [`xwing`] decodes X-Wing's public keys and ciphertexts, of any length,
//!   and uses each.
//! - `outside`, with the `outside` feature only, decodes an RSA key of a
//!   server outside the realm, verifies with it, or opens an AES-SIV
//!   ciphertext.
//! - [`differential`] compares `aspis-crypto` with an [`Oracle`], which C71
//!   implements with libcrux (rule 8).
//!
//! Each decoding entry returns the refusal its input met, or `Ok` if the
//! input was accepted or held nothing to decode. Fuzz targets ignore it;
//! the replay tests use it to show that the corpus reaches every refusal.
//!
//! Selectors keep their numbers whatever the features, so a corpus means
//! the same in every build. A selector whose family isn't built does
//! nothing: [`aead_open`] returns `Ok` for AES-128-GCM without `quic`, as
//! for input with nothing to decode, and [`differential`] skips the
//! primitive.
//! [`Error::OutputLength`] and [`Error::SigningFailed`] are never
//! returned: the entries size their own buffers, and signing fails only if
//! a library breaks its contract.
//!
//! Each target's `max_len` is its format's limit plus 1 KiB (call-language
//! "The gate for each target", item 1): for [`public_key`], 1 + 2,350 + 1
//! KiB; for [`ciphertext`], 1,088 + 1 KiB; for [`signature`], 1 + 3,693 + 1
//! KiB; for [`key_share`] and [`xwing`], 1 + 1,216 + 1 KiB; for
//! [`verify`], 1 + 2,350 + 3,693 + 2 + 300 + 1 KiB of message;
//! for [`aead_open`], 1 + 12 + 1 + 255 + [`MAX_CIPHERTEXT`] + 1 KiB; for
//! [`algorithm`], 1 + 64 + 1 KiB; for `outside`, 1 + 1 + 526 + 512 + 1 KiB
//! for a key, a signature and a message, and 1 + 1 + 256 + 256 + 2 KiB + 1
//! KiB for AES-SIV; for [`differential`], 1 + 1,952 + 3,309 + 2 + 300 + 1 KiB.

use crate::Error;

/// **A test's key,** from 416 octets that a test made up: any ML-DSA seed
/// beside the two primes of a committed test key. So a model of a realm has as
/// many keys as it needs, and no test searches for primes. A stored key goes
/// through [`from_bytes`](crate::composite::CompositeSigningKey::from_bytes),
/// which compares its public key.
#[cfg(feature = "composite")]
pub fn test_key(
    octets: &[u8; crate::composite::PRIVATE_KEY_LEN],
) -> Result<crate::composite::CompositeSigningKey, Error> {
    crate::composite::CompositeSigningKey::unchecked(octets)
}

/// The seed of the fixed X25519 key [`public_key`] exchanges with.
pub const X25519_SEED: [u8; 32] = [0x58; 32];
/// The seed d ‖ z of the fixed ML-KEM-768 key [`ciphertext`] decapsulates
/// with.
pub const ML_KEM_SEED: [u8; 64] = [0x4b; 64];
/// The random octets m with which [`key_share`] encapsulates to a client
/// share. The server's ephemeral X25519 key there is [`X25519_SEED`]'s,
/// and the fixed client key is that of [`ML_KEM_SEED`] and
/// [`X25519_SEED`].
pub const KEY_SHARE_M: [u8; 32] = [0x6d; 32];
/// The fixed X-Wing secret key with which [`xwing`] decapsulates.
pub const XWING_SECRET_KEY: [u8; 32] = [0x57; 32];
/// The random octets with which [`xwing`] encapsulates to a public key.
pub const XWING_RANDOMNESS: [u8; 64] = [0x77; 64];
/// The fixed key [`aead_open`] opens with, for ChaCha20-Poly1305 and
/// AES-256-GCM. AES-128-GCM, with the `quic` feature, takes its first 16
/// octets, `AEAD_128_KEY`. The replay tests seal their seeds with them.
pub const AEAD_KEY: [u8; 32] = [0xae; 32];
/// The fixed AES-128-GCM key of [`aead_open`]: [`AEAD_KEY`]'s first 16
/// octets (feature `quic`).
#[cfg(feature = "quic")]
pub const AEAD_128_KEY: [u8; 16] = [0xae; 16];
/// The longest AEAD plaintext the entries take: TLS 1.3's record limit,
/// 2^14 octets (RFC 9846, section 5.1). Longer input is cut to it.
pub const MAX_PLAINTEXT: usize = 1 << 14;
/// The longest ciphertext and tag [`aead_open`] takes: TLS 1.3's limit
/// for a protected record, 2^14 + 256 octets (RFC 9846, section 5.2).
/// Longer input is cut to it.
pub const MAX_CIPHERTEXT: usize = MAX_PLAINTEXT + 256;
/// The longest context [`verify`] and [`differential`] read: past the
/// limit of 255, so [`Error::ContextTooLong`] is reached.
pub const MAX_FUZZ_CONTEXT: usize = 300;
/// The longest SHAKE256 output [`differential`] compares.
pub const MAX_XOF: usize = 1024;
/// How many primitives [`differential`] selects among, by octet 0.
pub const DIFFERENTIAL_PRIMITIVES: u8 = 30;
/// The fixed AES-SIV-CMAC-512 key of `outside`. AES-SIV-CMAC-256 takes
/// [`AEAD_KEY`] (feature `outside`).
#[cfg(feature = "outside")]
pub const SIV_512_KEY: [u8; 64] = [0x51; 64];
/// The longest AES-SIV tag and ciphertext `outside` takes, 2 KiB: a time
/// packet fits in one Ethernet frame. Longer input is cut to it.
#[cfg(feature = "outside")]
pub const MAX_SIV: usize = 2048;

/// The seeds of [`RSA_KEYS`], for RSA's key search.
#[cfg(feature = "composite")]
pub const RSA_KEY_SEEDS: [[u8; 48]; 2] = [counting(0x0f), counting(0x49)];
/// The RSA-3072 private keys [`differential`] signs with, each p ‖ q. They
/// are pinned because searching for a key on each input would be far too
/// slow, and no oracle generates one. [`RSA_KEY_SEEDS`] gives them, which
/// `kat` checks, and so did a separate implementation of the search
/// (`tests/data/README.md`). Anyone can read them, so they protect nothing.
#[cfg(feature = "composite")]
pub const RSA_KEYS: [[u8; 384]; 2] = [
    unhex(concat!(
        "d1928b8507812709a1833bb798c5aaa8cbd722e73eb3d99aa3fc58c4483cbf25",
        "5c4d518047842c343be8ec58b53d55ac54f0450fa8906e8109953f1f98afb1eb",
        "ecc7a37b8165191070a90d1296a930588b5f9d9a38f29dd0c433d92d5c95c468",
        "f8bdab0a06b024764f4d71b671dcbf252485289ecf8918318db755c928159ac1",
        "26af19c9227c992a1ce20665db970e8d027ed979be025b0646aa6f512e2b862c",
        "0da4d3f9cfd6e4a66a5669e9034327c792bce353f7323fda5b46043ed7c15995",
        "e7990c3c1261ca70b79062a2dd2d06d5a72364af16abddf5014ded5c5de5e067",
        "307b7c160f0a125b852ac0ec459974739af1a781215bb89d6f4c7dddbb41ff9f",
        "f3931bb27cdcc2218a9ca4ffd49f181f14590be58facf946de6af1cdc0adc865",
        "6e54961c6c8f9be6b859e7eb7725981f320a898a287fc2a49e3ced4c3d10f3a4",
        "40459dd9c89917b63b7022133d8c6466cb0cc26a7ae8d57470fc746515dfcb55",
        "a277e88d8b63e12522ff77efdc40455bba015fb548882d74220a7ff34583d9ed",
    )),
    unhex(concat!(
        "e814f1830aad09d8b1f9436a134cc36cbf4fd38d1270e8f6de6dc67ba6e634af",
        "d6e3b05022e708de86eab3b5ca624209a04a5190eea156ab0c4ea30cea613ff2",
        "79c5b174fd3815558942be83b43d438b5832681c1e3d9c952dde77f7155be79d",
        "7cfc7c5d8f55b3c54be417623bd56a9504fa221e692c62666e182f874fce99cd",
        "9c4bc0e44d199d6ebb58f74449c5b74e9f0aab98a9b86fc10fb94cdb4d14aa43",
        "68820a6578eca994ca7544d4d71015647475654cb6a6fa77f64c64e22f46c11d",
        "dd512f5720448587f40609e557824024c2c2b3cc9c9557656b9e7330dd65b7ee",
        "7b4619755273a5a949a993282e80f10a808c282d10b58c9d30dcd1dc5e15a67a",
        "4e8705eafe89b9ee974d58bf97d3da35ffdee8fc6bf192c067f50a927002c894",
        "304fd8ce7b1dad8610c3aa25c8b8030fa6583a6d7c0ffd6536d551da2ca4b63b",
        "f99cfb66f5851fd69aca1994fd78232469baf42cbb2ff7f19b40df805d34eec9",
        "007b9b455e6478df1627f5554c10f80a217bfae70514199da7851d399ad9744b",
    )),
];

/// 48 octets that count up from `first`.
#[cfg(feature = "composite")]
const fn counting(first: u8) -> [u8; 48] {
    let mut out = [0; 48];
    let mut i = 0;
    while i < out.len() {
        out[i] = first + i as u8;
        i += 1;
    }
    out
}

/// The 384 octets of 768 lowercase hex digits.
#[cfg(feature = "composite")]
const fn unhex(hex: &str) -> [u8; 384] {
    const fn digit(c: u8) -> u8 {
        match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            _ => panic!("not a lowercase hex digit"),
        }
    }
    let hex = hex.as_bytes();
    assert!(hex.len() == 768);
    let mut out = [0; 384];
    let mut i = 0;
    while i < out.len() {
        out[i] = digit(hex[2 * i]) << 4 | digit(hex[2 * i + 1]);
        i += 1;
    }
    out
}

/// A broken property: `e` isn't one of the refusals `kinds` the decoder
/// documents.
fn refused(e: Error, kinds: &[Error]) -> Error {
    assert!(kinds.contains(&e), "undocumented refusal {e:?}");
    e
}

/// A cursor over fuzz input that takes fields in order. A field the input
/// runs out before is zero-padded ([`Input::array`]) or short
/// ([`Input::take`]).
struct Input<'a>(&'a [u8]);

#[allow(
    dead_code,
    reason = "which fields an entry takes depends on the families built"
)]
impl<'a> Input<'a> {
    /// Up to `n` octets: fewer if the input runs out.
    fn take(&mut self, n: usize) -> &'a [u8] {
        let (head, tail) = self.0.split_at(n.min(self.0.len()));
        self.0 = tail;
        head
    }

    /// `N` octets, zero-padded if the input runs out.
    fn array<const N: usize>(&mut self) -> [u8; N] {
        let mut out = [0; N];
        let got = self.take(N);
        out[..got.len()].copy_from_slice(got);
        out
    }

    fn byte(&mut self) -> u8 {
        self.array::<1>()[0]
    }

    /// A big-endian `u16`.
    fn u16(&mut self) -> u16 {
        u16::from_be_bytes(self.array())
    }

    /// A context's length (a big-endian `u16` modulo
    /// [`MAX_FUZZ_CONTEXT`] + 1), then the context.
    fn context(&mut self) -> &'a [u8] {
        let n = usize::from(self.u16()) % (MAX_FUZZ_CONTEXT + 1);
        self.take(n)
    }

    /// A one-octet length, then that many octets.
    fn short(&mut self) -> &'a [u8] {
        let n = usize::from(self.byte());
        self.take(n)
    }

    fn rest(self) -> &'a [u8] {
        self.0
    }
}

/// Public-key decoding (ADR 0069, rule 5). Octet 0 picks the key type, mod
/// 5: X25519, Ed25519, an ML-KEM-768 encapsulation key, an ML-DSA-65
/// verifying key, or a composite key. The rest is the key, of any length.
///
/// Properties: an accepted key's `to_bytes` is the input. Every refusal
/// is `Length`, `Encoding` (Ed25519, and the composite's RSA half),
/// `WeakKey` (Ed25519) or `Modulus` (ML-KEM). An X25519 key is also used in an exchange
/// with [`X25519_SEED`]'s key, which gives a secret that isn't all zeros,
/// or `NonContributory` (RFC 7748, section 6.1).
#[cfg(all(
    feature = "x25519",
    feature = "ed25519",
    feature = "ml-kem",
    feature = "composite"
))]
pub fn public_key(data: &[u8]) -> Result<(), Error> {
    use crate::composite::CompositeVerifyingKey;
    use crate::ed25519::Ed25519VerifyingKey;
    use crate::ml_dsa::MlDsa65VerifyingKey;
    use crate::ml_kem::MlKem768EncapsulationKey;
    use crate::x25519::{X25519PublicKey, X25519SecretKey};
    use Error::{Encoding, Length, Modulus, NonContributory, WeakKey};

    let Some((&which, key)) = data.split_first() else {
        return Ok(());
    };
    match which % 5 {
        0 => {
            let pk = X25519PublicKey::from_bytes(key).map_err(|e| refused(e, &[Length]))?;
            assert!(pk.to_bytes() == key, "X25519 key doesn't re-encode");
            match X25519SecretKey::from_seed(&X25519_SEED).diffie_hellman(&pk) {
                Ok(s) => assert!(s.as_bytes() != &[0; 32], "all-zero X25519 secret"),
                Err(e) => return Err(refused(e, &[NonContributory])),
            }
        }
        1 => {
            let pk = Ed25519VerifyingKey::from_bytes(key)
                .map_err(|e| refused(e, &[Length, Encoding, WeakKey]))?;
            assert!(pk.to_bytes() == key, "Ed25519 key doesn't re-encode");
        }
        2 => {
            let ek = MlKem768EncapsulationKey::from_bytes(key)
                .map_err(|e| refused(e, &[Length, Modulus]))?;
            assert!(ek.to_bytes() == key, "ML-KEM key doesn't re-encode");
        }
        3 => {
            let vk = MlDsa65VerifyingKey::from_bytes(key).map_err(|e| refused(e, &[Length]))?;
            assert!(vk.to_bytes() == key, "ML-DSA key doesn't re-encode");
        }
        _ => {
            let vk = CompositeVerifyingKey::from_bytes(key)
                .map_err(|e| refused(e, &[Length, Encoding]))?;
            assert!(vk.to_bytes() == key, "composite key doesn't re-encode");
        }
    }
    Ok(())
}

/// ML-KEM-768 ciphertext decoding. The input is the ciphertext, of any
/// length.
///
/// Properties: the only refusal is `Length`; an accepted ciphertext
/// re-encodes to itself, and decapsulating it under [`ML_KEM_SEED`]'s key
/// gives the same secret twice (FIPS 203, Algorithm 18, is deterministic).
#[cfg(feature = "ml-kem")]
pub fn ciphertext(data: &[u8]) -> Result<(), Error> {
    use crate::ml_kem::{MlKem768Ciphertext, MlKem768DecapsulationKey};

    let ct = MlKem768Ciphertext::from_bytes(data).map_err(|e| refused(e, &[Error::Length]))?;
    assert!(ct.to_bytes() == data, "ciphertext doesn't re-encode");
    let dk = MlKem768DecapsulationKey::from_seed(&ML_KEM_SEED);
    assert!(
        dk.decapsulate(&ct) == dk.decapsulate(&ct),
        "decapsulation isn't deterministic"
    );
    Ok(())
}

/// X25519MLKEM768 key-share decoding (RFC 10024, sections 4.1 and 4.2).
/// Octet 0 picks the share, mod 2: a client share (0) or a server share
/// (1). The rest is the share, of any length.
///
/// Properties: an accepted share re-encodes to itself.
///
/// - A client share's refusals are `Length` and `Modulus`. An accepted one
///   is encapsulated to with [`KEY_SHARE_M`] and [`X25519_SEED`]'s key,
///   twice: both give the same server share, which decodes back to
///   itself, and the same secret, or both give `NonContributory`.
/// - A server share's only refusal at decoding is `Length`. An accepted
///   one is decapsulated twice with the fixed client key, of
///   [`ML_KEM_SEED`] and [`X25519_SEED`]: both give the same secret, or
///   both `NonContributory`.
///
/// Neither half of a secret is all zeros, so neither was left unfilled.
#[cfg(feature = "hybrid")]
pub fn key_share(data: &[u8]) -> Result<(), Error> {
    use crate::hybrid::{
        X25519MlKem768ClientShare, X25519MlKem768DecapsulationKey, X25519MlKem768ServerShare,
        X25519MlKem768SharedSecret,
    };
    use Error::{Length, Modulus, NonContributory};

    /// Both halves of a secret are other than all zeros.
    fn contributory(s: &X25519MlKem768SharedSecret) -> bool {
        let (ml_kem, x25519) = s.as_bytes().split_at(32);
        ml_kem != [0; 32] && x25519 != [0; 32]
    }

    let Some((&which, share)) = data.split_first() else {
        return Ok(());
    };
    if which % 2 == 0 {
        let client = X25519MlKem768ClientShare::from_bytes(share)
            .map_err(|e| refused(e, &[Length, Modulus]))?;
        assert!(client.to_bytes() == share, "client share doesn't re-encode");
        let first = client.encapsulate(&KEY_SHARE_M, &X25519_SEED);
        let again = client.encapsulate(&KEY_SHARE_M, &X25519_SEED);
        match (first, again) {
            (Ok((server, s)), Ok((server2, s2))) => {
                assert!(
                    server == server2 && s == s2,
                    "encapsulation isn't deterministic"
                );
                let bytes = server.to_bytes();
                assert!(
                    X25519MlKem768ServerShare::from_bytes(&bytes) == Ok(server),
                    "server share doesn't decode back"
                );
                assert!(contributory(&s), "an all-zero half in the secret");
            }
            (Err(e), Err(e2)) => {
                assert!(e == e2, "encapsulation isn't deterministic");
                return Err(refused(e, &[NonContributory]));
            }
            _ => panic!("encapsulation isn't deterministic"),
        }
    } else {
        let server =
            X25519MlKem768ServerShare::from_bytes(share).map_err(|e| refused(e, &[Length]))?;
        assert!(server.to_bytes() == share, "server share doesn't re-encode");
        let client = X25519MlKem768DecapsulationKey::from_seed(&ML_KEM_SEED, &X25519_SEED);
        let first = client.decapsulate(&server);
        assert!(
            first == client.decapsulate(&server),
            "decapsulation isn't deterministic"
        );
        let s = first.map_err(|e| refused(e, &[NonContributory]))?;
        assert!(contributory(&s), "an all-zero half in the secret");
    }
    Ok(())
}

/// Signature decoding. Octet 0 picks the scheme, mod 3: Ed25519,
/// ML-DSA-65 or the composite. The rest is the signature, of any length.
///
/// Properties: every refusal is `Length` or `Encoding`, and an accepted
/// signature's `to_bytes` is the input. Whether a composite's RSA half is
/// below the modulus takes the key, so [`verify`] checks it.
#[cfg(all(feature = "ed25519", feature = "composite"))]
pub fn signature(data: &[u8]) -> Result<(), Error> {
    use crate::composite::CompositeSignature;
    use crate::ed25519::Ed25519Signature;
    use crate::ml_dsa::MlDsa65Signature;
    use Error::{Encoding, Length};

    let Some((&which, sig)) = data.split_first() else {
        return Ok(());
    };
    let kinds = &[Length, Encoding];
    let same = match which % 3 {
        0 => {
            Ed25519Signature::from_bytes(sig)
                .map_err(|e| refused(e, kinds))?
                .to_bytes()
                == sig
        }
        1 => {
            MlDsa65Signature::from_bytes(sig)
                .map_err(|e| refused(e, kinds))?
                .to_bytes()
                == sig
        }
        _ => {
            CompositeSignature::from_bytes(sig)
                .map_err(|e| refused(e, kinds))?
                .to_bytes()
                == sig
        }
    };
    assert!(same, "signature doesn't re-encode");
    Ok(())
}

/// Decoding and verification together. Octet 0 picks the scheme, mod 3:
/// Ed25519, ML-DSA-65 or the composite. Then come the public key and the
/// signature, each at its scheme's length (shorter if the input runs out,
/// which decoding refuses); for ML-DSA-65 and the composite, a big-endian
/// `u16` context length, taken modulo [`MAX_FUZZ_CONTEXT`] + 1, and the
/// context; and the rest is the message.
///
/// Properties: a bad key or signature is refused at decoding, with
/// `Length`, `Encoding` or, for Ed25519, `WeakKey`. A context over 255 octets gives
/// `ContextTooLong`. A message that starts with the composite's prefix
/// never verifies under a standalone scheme (RFC 10073, section 9.4).
/// Verifying again gives the same result.
#[cfg(all(feature = "ed25519", feature = "composite"))]
pub fn verify(data: &[u8]) -> Result<(), Error> {
    use crate::composite::{self, CompositeSignature, CompositeVerifyingKey};
    use crate::ed25519::{Ed25519Signature, Ed25519VerifyingKey};
    use crate::ml_dsa::{self, MlDsa65Signature, MlDsa65VerifyingKey};
    use crate::{COMPOSITE_PREFIX, ed25519};
    use Error::{ContextTooLong, Encoding, Length, Verification, WeakKey};

    let mut input = Input(data);
    let Some(&which) = data.first() else {
        return Ok(());
    };
    input.byte();
    let decoding = &[Length, Encoding];
    let (result, ctx_len, standalone) = match which % 3 {
        0 => {
            let pk = Ed25519VerifyingKey::from_bytes(input.take(ed25519::PUBLIC_KEY_LEN))
                .map_err(|e| refused(e, &[Length, Encoding, WeakKey]))?;
            let sig = Ed25519Signature::from_bytes(input.take(ed25519::SIGNATURE_LEN))
                .map_err(|e| refused(e, decoding))?;
            let msg = input.rest();
            let r = pk.verify(msg, &sig);
            assert!(r == pk.verify(msg, &sig), "Ed25519 isn't deterministic");
            (r, 0, msg.starts_with(COMPOSITE_PREFIX))
        }
        1 => {
            let pk = MlDsa65VerifyingKey::from_bytes(input.take(ml_dsa::VERIFYING_KEY_LEN))
                .map_err(|e| refused(e, decoding))?;
            let sig = MlDsa65Signature::from_bytes(input.take(ml_dsa::SIGNATURE_LEN))
                .map_err(|e| refused(e, decoding))?;
            let ctx = input.context();
            let msg = input.rest();
            let r = pk.verify(msg, ctx, &sig);
            assert!(r == pk.verify(msg, ctx, &sig), "ML-DSA isn't deterministic");
            (r, ctx.len(), msg.starts_with(COMPOSITE_PREFIX))
        }
        _ => {
            let pk = CompositeVerifyingKey::from_bytes(input.take(composite::PUBLIC_KEY_LEN))
                .map_err(|e| refused(e, decoding))?;
            let sig = CompositeSignature::from_bytes(input.take(composite::SIGNATURE_LEN))
                .map_err(|e| refused(e, decoding))?;
            let ctx = input.context();
            let msg = input.rest();
            let r = pk.verify(msg, ctx, &sig);
            assert!(
                r == pk.verify(msg, ctx, &sig),
                "composite isn't deterministic"
            );
            (r, ctx.len(), false)
        }
    };
    if ctx_len > ml_dsa::MAX_CONTEXT {
        assert!(result == Err(ContextTooLong), "a long context was taken");
    } else if standalone {
        assert!(
            result == Err(Verification),
            "a composite half verified alone"
        );
    }
    result.map_err(|e| refused(e, &[ContextTooLong, Verification]))
}

/// AEAD opening. Octet 0 picks the AEAD, mod 3: ChaCha20-Poly1305 (0)
/// or AES-256-GCM (1) under [`AEAD_KEY`], or AES-128-GCM (2) under
/// `AEAD_128_KEY`, the last with the `quic` feature only. Then come the
/// 12-octet nonce, a one-octet aad length and the aad, and the rest is
/// ciphertext ‖ tag, cut to [`MAX_CIPHERTEXT`]. QUIC's packets and Retry
/// tags (RFC 9001) reach the same decoder as TLS records.
///
/// Properties: input shorter than a tag gives `Length`, and only such
/// input does: any other that doesn't open gives `Verification`, with
/// the output zeroed. Input that opens seals back to itself. Input of at
/// least a tag's length is also opened in place, as ciphertext then its
/// last 16 octets as the tag, and `open_in_place` gives the same
/// verdict as `open`: the same plaintext when it opens, and a buffer
/// zeroed when it doesn't. That buffer starts as the ciphertext, and
/// `aes-gcm` and `chacha20poly1305` check the tag before they decrypt,
/// so the in-place zero check binds only when the ciphertext isn't all
/// zeros. Without `quic`,
/// selector 2 returns `Ok` and opens nothing, so the selectors keep
/// their numbers.
#[cfg(feature = "aead")]
pub fn aead_open(data: &[u8]) -> Result<(), Error> {
    #[cfg(feature = "quic")]
    use crate::aead::Aes128GcmKey;
    use crate::aead::{Aes256GcmKey, ChaCha20Poly1305Key, NONCE_LEN, TAG_LEN};

    /// Opens into a buffer that starts non-zero, and in place, then
    /// checks the results.
    macro_rules! check {
        ($key:expr, $nonce:expr, $aad:expr, $input:expr) => {{
            let (key, nonce, aad, input) = ($key, $nonce, $aad, $input);
            // The input is cut to MAX_CIPHERTEXT, far inside every
            // cipher's limit, so only a missing tag gives `Length`.
            let short = input.len() < TAG_LEN;
            let n = input.len().saturating_sub(TAG_LEN);
            let mut out = [0xa5; MAX_CIPHERTEXT];
            let opened = key.open(nonce, aad, input, &mut out[..n]);
            // The same ciphertext and tag, opened in place.
            let mut buf = [0; MAX_CIPHERTEXT];
            let in_place = if short {
                None
            } else {
                let (ct, tag) = input.split_at(n);
                let tag: &[u8; TAG_LEN] = tag.try_into().expect("a tag's 16 octets");
                buf[..n].copy_from_slice(ct);
                Some(key.open_in_place(nonce, aad, &mut buf[..n], tag))
            };
            match opened {
                Ok(len) => {
                    assert!(len == n, "AEAD plaintext length");
                    assert!(
                        in_place == Some(Ok(())) && buf[..n] == out[..n],
                        "AEAD opens differently in place"
                    );
                    let mut again = [0; MAX_CIPHERTEXT];
                    let sealed = key
                        .seal(nonce, aad, &out[..n], &mut again)
                        .expect("a buffer of MAX_CIPHERTEXT holds it");
                    assert!(&again[..sealed] == input, "AEAD doesn't seal back");
                    Ok(())
                }
                Err(e) => {
                    assert!(
                        (e == Error::Length) == short,
                        "AEAD refused for the wrong reason: {e:?}"
                    );
                    if e == Error::Verification {
                        assert!(out[..n].iter().all(|&b| b == 0), "AEAD output not zeroed");
                        assert!(
                            in_place == Some(Err(Error::Verification)),
                            "AEAD opens differently in place"
                        );
                        assert!(
                            buf[..n].iter().all(|&b| b == 0),
                            "AEAD buffer not zeroed in place"
                        );
                    }
                    Err(refused(e, &[Error::Length, Error::Verification]))
                }
            }
        }};
    }

    let Some(&which) = data.first() else {
        return Ok(());
    };
    let mut input = Input(data);
    input.byte();
    let nonce: [u8; NONCE_LEN] = input.array();
    let aad = input.short();
    let rest = input.rest();
    let rest = &rest[..rest.len().min(MAX_CIPHERTEXT)];
    match which % 3 {
        0 => check!(
            ChaCha20Poly1305Key::from_bytes(&AEAD_KEY),
            &nonce,
            aad,
            rest
        ),
        1 => check!(Aes256GcmKey::from_bytes(&AEAD_KEY), &nonce, aad, rest),
        #[cfg(feature = "quic")]
        _ => check!(Aes128GcmKey::from_bytes(&AEAD_128_KEY), &nonce, aad, rest),
        #[cfg(not(feature = "quic"))]
        _ => Ok(()),
    }
}

/// Algorithm identifiers (ADR 0069, rule 6). Octet 0 picks the form, mod
/// 3: an OID's DER content octets (the rest); a TLS codepoint (octet 1 the
/// registry, mod 3: group, signature scheme or cipher suite; then a
/// big-endian `u16`); or a JOSE name (octet 1 the registry, mod 2: `alg`
/// or `enc`; then the rest, as UTF-8).
///
/// Properties: the only refusal is `UnknownAlgorithm`, and an accepted
/// identifier maps back to the same one.
pub fn algorithm(data: &[u8]) -> Result<(), Error> {
    use crate::algorithm::{Algorithm, JoseName, TlsCodepoint};

    let Some((&which, rest)) = data.split_first() else {
        return Ok(());
    };
    let unknown = |e| refused(e, &[Error::UnknownAlgorithm]);
    match which % 3 {
        0 => {
            let alg = Algorithm::from_oid_der(rest).map_err(unknown)?;
            assert!(alg.oid_der() == Some(rest), "OID doesn't map back");
            assert!(alg.oid().is_some(), "an OID without its dotted form");
        }
        1 => {
            let mut input = Input(rest);
            let registry = input.byte();
            let value = input.u16();
            let cp = match registry % 3 {
                0 => TlsCodepoint::NamedGroup(value),
                1 => TlsCodepoint::SignatureScheme(value),
                _ => TlsCodepoint::CipherSuite(value),
            };
            let alg = Algorithm::from_tls(cp).map_err(unknown)?;
            assert!(alg.tls() == Some(cp), "TLS codepoint doesn't map back");
        }
        _ => {
            let Some((&registry, rest)) = rest.split_first() else {
                return Err(Error::UnknownAlgorithm);
            };
            let name = core::str::from_utf8(rest).map_err(|_| Error::UnknownAlgorithm)?;
            let name = if registry % 2 == 0 {
                JoseName::Alg(name)
            } else {
                JoseName::Enc(name)
            };
            let alg = Algorithm::from_jose(name).map_err(unknown)?;
            assert!(alg.jose() == Some(name), "JOSE name doesn't map back");
        }
    }
    Ok(())
}

/// X-Wing's decoders (draft-connolly-cfrg-xwing-kem-11). Octet 0 picks what
/// follows, mod 2: a public key (0) or a ciphertext (1). The rest is it, of
/// any length.
///
/// Properties: an accepted input re-encodes to itself.
///
/// - A public key's refusals are `Length` and `Modulus`. An accepted one is
///   encapsulated to with [`XWING_RANDOMNESS`], twice: both give the same
///   ciphertext, which decodes back to itself, and the same secret, or both
///   give `NonContributory`.
/// - A ciphertext's only refusal at decoding is `Length`. An accepted one is
///   decapsulated twice with [`XWING_SECRET_KEY`]: both give the same
///   secret, or both `NonContributory`.
#[cfg(feature = "sealed")]
pub fn xwing(data: &[u8]) -> Result<(), Error> {
    use crate::xwing::{XWingCiphertext, XWingPublicKey, XWingSecretKey};
    use Error::{Length, Modulus, NonContributory};

    let Some((&which, octets)) = data.split_first() else {
        return Ok(());
    };
    if which % 2 == 0 {
        let key = XWingPublicKey::from_bytes(octets).map_err(|e| refused(e, &[Length, Modulus]))?;
        assert!(key.to_bytes() == octets, "public key doesn't re-encode");
        let first = key.encapsulate(&XWING_RANDOMNESS);
        assert!(
            first == key.encapsulate(&XWING_RANDOMNESS),
            "encapsulation isn't deterministic"
        );
        let (ct, _) = first.map_err(|e| refused(e, &[NonContributory]))?;
        assert!(
            XWingCiphertext::from_bytes(&ct.to_bytes()) == Ok(ct),
            "ciphertext doesn't decode back"
        );
    } else {
        let ct = XWingCiphertext::from_bytes(octets).map_err(|e| refused(e, &[Length]))?;
        assert!(ct.to_bytes() == octets, "ciphertext doesn't re-encode");
        let key = XWingSecretKey::from_bytes(&XWING_SECRET_KEY).expect("not zeros");
        let first = key.decapsulate(&ct);
        assert!(
            first == key.decapsulate(&ct),
            "decapsulation isn't deterministic"
        );
        first.map_err(|e| refused(e, &[NonContributory]))?;
    }
    Ok(())
}

/// What servers outside the realm send (feature `outside`). Octet 0 picks
/// one of three, mod 3:
///
/// - **0, an RSA key.** The rest is an `RSAPublicKey` in DER, of any
///   length. An accepted one is the one DER form of its own modulus, which
///   has 256 to 512 octets. Every refusal is `Length` or `Encoding`.
/// - **1, a key and a signature.** Octet 1 picks PKCS #1 v1.5 (even) or
///   PSS (odd). Then come the key, whose own DER header says how long it
///   is, a signature as long as its modulus (shorter if the input runs
///   out), and the message. A bad key is refused as above, a short
///   signature with `Length`, and one that doesn't verify with
///   `Verification`. Verifying again gives the same, and no signature
///   verifies under both schemes.
/// - **2, an AES-SIV ciphertext.** Octet 1 picks AES-SIV-CMAC-256 (even)
///   under [`AEAD_KEY`] or -512 (odd) under [`SIV_512_KEY`]. Then come the
///   nonce and the aad, each after a one-octet length, and the rest is tag
///   ‖ ciphertext, cut to [`MAX_SIV`]. An empty nonce, or less than a tag,
///   gives `Length`, and nothing else does. What opens seals back to
///   itself, and anything else gives `Verification` with the output
///   zeroed.
#[cfg(feature = "outside")]
pub fn outside(data: &[u8]) -> Result<(), Error> {
    use crate::outside::rsa::{MAX_MODULUS_LEN, MIN_MODULUS_LEN, RsaVerifyingKey};
    use crate::outside::siv::{AesSivCmac256Key, AesSivCmac512Key, TAG_LEN};
    use Error::{Encoding, Length, Verification};

    macro_rules! open {
        ($key:expr, $nonce:expr, $aad:expr, $input:expr) => {{
            let (key, nonce, aad, input) = ($key, $nonce, $aad, $input);
            let short = nonce.is_empty() || input.len() < TAG_LEN;
            let n = input.len().saturating_sub(TAG_LEN);
            let mut out = [0xa5; MAX_SIV];
            match key.open(nonce, aad, input, &mut out[..n]) {
                Ok(len) => {
                    assert!(len == n && !short, "AES-SIV plaintext length");
                    let mut again = [0; MAX_SIV];
                    let sealed = key.seal(nonce, aad, &out[..n], &mut again);
                    assert!(sealed == Ok(input.len()), "AES-SIV doesn't seal back");
                    assert!(&again[..input.len()] == input, "AES-SIV doesn't seal back");
                    Ok(())
                }
                Err(e) => {
                    assert!((e == Length) == short, "AES-SIV refused with {e:?}");
                    if e == Verification {
                        assert!(out[..n].iter().all(|&b| b == 0), "output not zeroed");
                    }
                    Err(refused(e, &[Length, Verification]))
                }
            }
        }};
    }

    let Some((&which, rest)) = data.split_first() else {
        return Ok(());
    };
    match which % 3 {
        0 => {
            let key =
                RsaVerifyingKey::from_der(rest).map_err(|e| refused(e, &[Length, Encoding]))?;
            let n = key.modulus_len();
            assert!((MIN_MODULUS_LEN..=MAX_MODULUS_LEN).contains(&n));
            // The two headers with a zero octet, the modulus and the
            // exponent.
            assert!(rest.len() == 9 + n + 5, "another form of an RSA key");
            assert!(
                RsaVerifyingKey::from_modulus(&rest[9..9 + n]) == Ok(key),
                "an RSA key that isn't its modulus's"
            );
            Ok(())
        }
        1 => {
            let mut input = Input(rest);
            let pss = input.byte() % 2 == 1;
            // Every accepted key has a SEQUENCE header of four octets.
            let len = match input.0 {
                [0x30, 0x82, high, low, ..] => 4 + usize::from(u16::from_be_bytes([*high, *low])),
                _ => 0,
            };
            let key = RsaVerifyingKey::from_der(input.take(len))
                .map_err(|e| refused(e, &[Length, Encoding]))?;
            let sig = input.take(key.modulus_len());
            let msg = input.rest();
            let both = || [key.verify_pkcs1v15(msg, sig), key.verify_pss(msg, sig)];
            let results = both();
            assert!(results == both(), "RSA verification isn't deterministic");
            assert!(
                results != [Ok(()), Ok(())],
                "a signature under both RSA schemes"
            );
            results[usize::from(pss)].map_err(|e| {
                assert!((e == Length) == (sig.len() < key.modulus_len()));
                refused(e, &[Length, Verification])
            })
        }
        _ => {
            let mut input = Input(rest);
            let long = input.byte() % 2 == 1;
            let nonce = input.short();
            let aad = input.short();
            let rest = input.rest();
            let rest = &rest[..rest.len().min(MAX_SIV)];
            if long {
                open!(AesSivCmac512Key::from_bytes(&SIV_512_KEY), nonce, aad, rest)
            } else {
                open!(AesSivCmac256Key::from_bytes(&AEAD_KEY), nonce, aad, rest)
            }
        }
    }
}

/// An independent implementation that [`differential`] compares
/// `aspis-crypto` with (ADR 0069, rule 8). C71's `fuzz/` workspace
/// implements it with libcrux, which never enters the product's lock file.
///
/// Every method has a default that returns `None`, meaning the oracle
/// lacks the primitive; the comparison is then skipped. Inputs and outputs
/// are fixed-size or borrowed. There is no composite method: no oracle
/// implements RFC 10073, so [`differential`] checks the composite through
/// its two components. It builds M′ itself and compares each half with the
/// oracle's ML-DSA-65 and RSA-PSS over M′. Nor is there a method for RSA's
/// key generation, which libcrux doesn't have.
///
/// QUIC's header protection is compared through its AES block function,
/// which libcrux-aes gives only behind its `acvp` feature. There is no
/// ChaCha20 method: libcrux-chacha20poly1305 keeps its raw ChaCha20
/// private, so the ChaCha20 mask is checked by the crate's tests against
/// RFC 8439's block function instead.
///
/// [`differential`] calls [`Self::aes128gcm_seal`], [`Self::aes128_ecb`]
/// and [`Self::aes256_ecb`] only when `aspis-crypto` is built with its
/// `quic` feature. The trait has them in every build, so an oracle is
/// written once, whatever features it is built against. They are the
/// oracle's AES, not this crate's, so they reach no AES-128 here.
///
/// Of the `outside` feature, only RSA-PSS has methods, for its three
/// sizes. libcrux has no AES-SIV and no PKCS #1 v1.5, so the crate's tests
/// check those two against Project Wycheproof's vectors and RFC 5297's
/// alone.
#[allow(unused_variables, reason = "the defaults ignore their inputs")]
pub trait Oracle {
    /// SHA-256 of `m`.
    fn sha256(&self, m: &[u8]) -> Option<[u8; 32]> {
        None
    }
    /// SHA-384 of `m`.
    fn sha384(&self, m: &[u8]) -> Option<[u8; 48]> {
        None
    }
    /// SHA-512 of `m`.
    fn sha512(&self, m: &[u8]) -> Option<[u8; 64]> {
        None
    }
    /// SHA3-256 of `m`.
    fn sha3_256(&self, m: &[u8]) -> Option<[u8; 32]> {
        None
    }
    /// Fills `out` with SHAKE256 of `m`.
    fn shake256(&self, m: &[u8], out: &mut [u8]) -> Option<()> {
        None
    }
    /// HMAC-SHA-256 of `m` under `key`.
    fn hmac_sha256(&self, key: &[u8], m: &[u8]) -> Option<[u8; 32]> {
        None
    }
    /// HMAC-SHA-384 of `m` under `key`.
    fn hmac_sha384(&self, key: &[u8], m: &[u8]) -> Option<[u8; 48]> {
        None
    }
    /// HMAC-SHA-512 of `m` under `key`.
    fn hmac_sha512(&self, key: &[u8], m: &[u8]) -> Option<[u8; 64]> {
        None
    }
    /// Fills `out` with HKDF-SHA-256 (extract with `salt`, then expand
    /// with `info`). `out` is at most 255 × 32 octets.
    fn hkdf_sha256(&self, salt: &[u8], ikm: &[u8], info: &[u8], out: &mut [u8]) -> Option<()> {
        None
    }
    /// Fills `out` with HKDF-SHA-384. `out` is at most 255 × 48 octets.
    fn hkdf_sha384(&self, salt: &[u8], ikm: &[u8], info: &[u8], out: &mut [u8]) -> Option<()> {
        None
    }
    /// Encrypts `pt` into `ct` (of the same length) and returns the tag.
    fn chacha20poly1305_seal(
        &self,
        key: &[u8; 32],
        nonce: &[u8; 12],
        aad: &[u8],
        pt: &[u8],
        ct: &mut [u8],
    ) -> Option<[u8; 16]> {
        None
    }
    /// As [`Self::chacha20poly1305_seal`], with AES-256-GCM.
    fn aes256gcm_seal(
        &self,
        key: &[u8; 32],
        nonce: &[u8; 12],
        aad: &[u8],
        pt: &[u8],
        ct: &mut [u8],
    ) -> Option<[u8; 16]> {
        None
    }
    /// As [`Self::chacha20poly1305_seal`], with AES-128-GCM.
    fn aes128gcm_seal(
        &self,
        key: &[u8; 16],
        nonce: &[u8; 12],
        aad: &[u8],
        pt: &[u8],
        ct: &mut [u8],
    ) -> Option<[u8; 16]> {
        None
    }
    /// One AES-128 block encryption (AES-ECB of one block), from which
    /// QUIC's AES-128 header-protection mask is taken (RFC 9001, section
    /// 5.4.3).
    fn aes128_ecb(&self, key: &[u8; 16], block: &[u8; 16]) -> Option<[u8; 16]> {
        None
    }
    /// As [`Self::aes128_ecb`], with AES-256.
    fn aes256_ecb(&self, key: &[u8; 32], block: &[u8; 16]) -> Option<[u8; 16]> {
        None
    }
    /// The raw X25519 function of RFC 7748, section 5, all-zero output
    /// included.
    fn x25519(&self, k: &[u8; 32], u: &[u8; 32]) -> Option<[u8; 32]> {
        None
    }
    /// The Ed25519 public key of `seed`.
    fn ed25519_public(&self, seed: &[u8; 32]) -> Option<[u8; 32]> {
        None
    }
    /// The Ed25519 signature of `m` under `seed`'s key.
    fn ed25519_sign(&self, seed: &[u8; 32], m: &[u8]) -> Option<[u8; 64]> {
        None
    }
    /// Whether `sig` verifies over `m` under `pk`; a key or signature the
    /// oracle can't decode is `Some(false)`.
    fn ed25519_verify(&self, pk: &[u8; 32], m: &[u8], sig: &[u8; 64]) -> Option<bool> {
        None
    }
    /// The ML-KEM-768 encapsulation key of the seed d ‖ z.
    fn ml_kem_768_public(&self, seed: &[u8; 64]) -> Option<[u8; 1184]> {
        None
    }
    /// Encapsulates to `ek` with the random octets `m`, writing the
    /// ciphertext and secret: `Some(true)`. `Some(false)` means the oracle
    /// refused `ek`, which must agree with [`Error::Modulus`].
    fn ml_kem_768_encapsulate(
        &self,
        ek: &[u8; 1184],
        m: &[u8; 32],
        ct: &mut [u8; 1088],
        ss: &mut [u8; 32],
    ) -> Option<bool> {
        None
    }
    /// Decapsulates `ct` with the key of the seed d ‖ z.
    fn ml_kem_768_decapsulate(&self, seed: &[u8; 64], ct: &[u8; 1088]) -> Option<[u8; 32]> {
        None
    }
    /// The ML-DSA-65 verifying key of the seed ξ.
    fn ml_dsa_65_public(&self, xi: &[u8; 32]) -> Option<[u8; 1952]> {
        None
    }
    /// The ML-DSA-65 signature of `m` under `ctx` (at most 255 octets),
    /// with `xi`'s key, hedged with `rnd` (FIPS 204, Algorithm 2).
    fn ml_dsa_65_sign(
        &self,
        xi: &[u8; 32],
        m: &[u8],
        ctx: &[u8],
        rnd: &[u8; 32],
    ) -> Option<[u8; 3309]> {
        None
    }
    /// Whether `sig` verifies over `m` under `ctx` and `pk`; a signature
    /// the oracle can't decode, or a context over 255 octets, is
    /// `Some(false)`.
    fn ml_dsa_65_verify(
        &self,
        pk: &[u8; 1952],
        m: &[u8],
        ctx: &[u8],
        sig: &[u8; 3309],
    ) -> Option<bool> {
        None
    }
    /// The RSASSA-PSS signature of `m` with SHA-256, MGF1 with SHA-256 and
    /// the 32-octet `salt` (RFC 8017, section 8.1.1), under the modulus `n`
    /// and the private exponent `d`, both big-endian. The public exponent
    /// is 65537.
    fn rsa_3072_sign(
        &self,
        n: &[u8; 384],
        d: &[u8; 384],
        salt: &[u8; 32],
        m: &[u8],
    ) -> Option<[u8; 384]> {
        None
    }
    /// Whether `sig` verifies over `m` under the modulus `n` and the
    /// exponent 65537, with the parameters of [`Self::rsa_3072_sign`]; a
    /// modulus the oracle refuses is `Some(false)`.
    fn rsa_3072_verify(&self, n: &[u8; 384], m: &[u8], sig: &[u8; 384]) -> Option<bool> {
        None
    }
    /// The X-Wing public key of the secret key `sk`.
    fn xwing_public(&self, sk: &[u8; 32]) -> Option<[u8; 1216]> {
        None
    }
    /// Encapsulates to `pk` with the random octets `randomness`, writing the
    /// ciphertext and secret: `Some(true)`. `Some(false)` means the oracle
    /// refused `pk`, which must agree with [`Error::Modulus`]. An all-zero
    /// X25519 secret is hashed like any other, as the draft has it.
    fn xwing_encapsulate(
        &self,
        pk: &[u8; 1216],
        randomness: &[u8; 64],
        ct: &mut [u8; 1120],
        ss: &mut [u8; 32],
    ) -> Option<bool> {
        None
    }
    /// Decapsulates `ct` with the secret key `sk`, an all-zero X25519 secret
    /// included.
    fn xwing_decapsulate(&self, sk: &[u8; 32], ct: &[u8; 1120]) -> Option<[u8; 32]> {
        None
    }
    /// As [`Self::rsa_3072_verify`], with a modulus of 2,048 bits.
    fn rsa_2048_verify(&self, n: &[u8; 256], m: &[u8], sig: &[u8; 256]) -> Option<bool> {
        None
    }
    /// As [`Self::rsa_3072_verify`], with a modulus of 4,096 bits.
    fn rsa_4096_verify(&self, n: &[u8; 512], m: &[u8], sig: &[u8; 512]) -> Option<bool> {
        None
    }
}

/// The differential target (ADR 0069, rule 8). Octet 0 picks a primitive,
/// mod [`DIFFERENTIAL_PRIMITIVES`]; fixed-size seeds and inputs follow,
/// zero-padded when the input runs out, and the rest is the message.
///
/// | Octet 0 | Primitive | Input after it |
/// |---|---|---|
/// | 0, 1, 2 | SHA-256, SHA-384, SHA-512 | the message |
/// | 3 | SHA3-256 | the message |
/// | 4 | SHAKE256 | a `u16` output length mod [`MAX_XOF`] + 1, the message |
/// | 5, 6, 7 | HMAC-SHA-256, -384, -512 | a one-octet key length, the key, the message |
/// | 8, 9 | HKDF-SHA-256, -384 | salt, ikm and info, each after a one-octet length; a `u16` output length mod 255 × HashLen + 1 |
/// | 10, 11 | ChaCha20-Poly1305, AES-256-GCM sealing | key, nonce, a one-octet aad length, the aad, the plaintext (cut to [`MAX_PLAINTEXT`]) |
/// | 12 | X25519, and the public key of k | k, u |
/// | 13 | Ed25519 key and signing | seed, the message |
/// | 14 | Ed25519 verification | public key, signature, the message |
/// | 15 | ML-KEM-768 key, encapsulation, decapsulation | seed d ‖ z, m |
/// | 16 | ML-KEM-768 encapsulation to any key | encapsulation key, m |
/// | 17 | ML-KEM-768 decapsulation of any ciphertext | seed d ‖ z, ciphertext |
/// | 18 | ML-DSA-65 key and signing | ξ, rnd, a one-octet context length, the context, the message |
/// | 19 | ML-DSA-65 verification | verifying key, signature, a `u16` context length mod 301, the context, the message |
/// | 20 | The composite's key, signing and verification | ξ, an octet that picks one of [`RSA_KEYS`] (mod 2), the 112 octets of rnd, a `u16` context length mod 301, the context, the message |
/// | 21 | AES-128-GCM sealing (feature `quic`) | a 16-octet key, nonce, a one-octet aad length, the aad, the plaintext (cut to [`MAX_PLAINTEXT`]) |
/// | 22, 23 | QUIC's AES-128 and AES-256 header-protection masks (feature `quic`) | a 16- or 32-octet key, the 16-octet sample |
/// | 24 | RSA-3072 PSS signing (feature `composite`) | an octet that picks one of [`RSA_KEYS`] (mod 2), the 32-octet salt, the 48-octet blinding seed, the message |
/// | 25 | RSA-3072 PSS verification (feature `composite`) | the 384-octet modulus, the signature, the message |
/// | 26 | X-Wing key, encapsulation, decapsulation (feature `sealed`) | the 32-octet secret key, the 64 random octets, an octet that picks what follows (mod 3): nothing, a public key to encapsulate to, or a ciphertext to decapsulate |
/// | 27, 28, 29 | RSA-2048, -3072 and -4096 PSS verification with a key from outside the realm (feature `outside`) | the modulus, the signature, the message |
///
/// Properties, wherever the oracle returns `Some`:
///
/// - every output is the oracle's: digests, MACs, HKDF output, ciphertext
///   and tags, public keys (X25519's, from its fixed-base path, against
///   the oracle's X25519(k, 9)), signatures (Ed25519 is deterministic,
///   ML-DSA-65 is with its hedge given, and RSA-PSS with its salt, whatever
///   its blinding), ciphertexts and shared secrets;
/// - ML-DSA-65 signing never fails: its context is at most 255 octets,
///   so the only failure left is rejection sampling running out, which
///   FIPS 204 bounds away;
/// - a header-protection mask is the first five octets of the oracle's
///   AES block encryption of the sample;
/// - a composite's public key is the oracle's ML-DSA-65 key then the
///   pinned RSA key, and its signature the oracle's ML-DSA-65 signature of
///   M′ under the label, then its RSA-PSS signature of M′, with M′ built
///   here, apart from the composite's code (RFC 10073, sections 2.2 and
///   3.2). A context over 255 octets gives [`Error::ContextTooLong`],
///   whatever rnd; otherwise an rnd with a part that is all zeros, the
///   hedge, the salt or the blinding seed, gives [`Error::SigningFailed`]
///   (rule 3), and no other input is refused. The signature verifies under
///   the composite's own verifier. With one bit flipped, in the half and
///   at the place rnd's first four octets pick, the composite's verifier
///   accepts it exactly when the oracle's ML-DSA-65 and RSA-PSS both
///   accept their halves over M′, so the verifier is never laxer and needs
///   both halves;
/// - RSA-PSS verification under any 384-octet modulus gives the oracle's
///   verdict. Both refuse a modulus that is even or has fewer than 3,072
///   bits, and a signature that isn't below it. The same holds for the
///   three sizes of a key from outside the realm;
/// - X25519 gives [`Error::NonContributory`] exactly when the oracle's raw
///   output is 32 zero octets, and the same octets otherwise;
/// - an ML-KEM-768 encapsulation key is refused with [`Error::Modulus`]
///   exactly when the oracle refuses it;
/// - X-Wing's public keys, ciphertexts and secrets are the oracle's. A
///   public key is refused with [`Error::Modulus`] exactly when the oracle
///   refuses it; [`Error::NonContributory`] comes exactly when the oracle's
///   X25519 gives 32 zero octets, and [`Error::KeyGeneration`] exactly when
///   the secret key or a half of the random octets is zeros, which ends the
///   comparison;
/// - `aspis-crypto`'s verifiers are never laxer: when one accepts, the
///   oracle accepts. `aspis-crypto` also refuses what the oracle may take:
///   non-canonical and small-order Ed25519 encodings (rule 5), and
///   messages that start with the composite's prefix (RFC 10073, section
///   9.4);
/// - `aspis-crypto`'s own signatures verify under its own verifiers,
///   except over a message that starts with the composite's prefix, and
///   its AEADs open what they sealed.
///
/// A primitive whose family isn't built is skipped: the entry returns
/// without comparing anything. Primitives 21 to 23 are built only with the
/// `quic` feature, and 27 to 29 only with `outside`. The selectors keep
/// their numbers without them, so [`DIFFERENTIAL_PRIMITIVES`] is 30 in
/// every build. Nothing secret is printed when a property breaks.
pub fn differential(oracle: &dyn Oracle, data: &[u8]) {
    let Some(&which) = data.first() else {
        return;
    };
    let mut input = Input(data);
    input.byte();
    let primitive = which % DIFFERENTIAL_PRIMITIVES;
    let _ = (oracle, &input);
    match primitive {
        #[cfg(feature = "sha2")]
        0..=2 => diff::sha2(oracle, primitive, input.rest()),
        #[cfg(feature = "sha3")]
        3 | 4 => diff::sha3(oracle, primitive, input),
        #[cfg(feature = "sha2")]
        5..=7 => diff::hmac(oracle, primitive, input),
        #[cfg(feature = "sha2")]
        8 | 9 => diff::hkdf(oracle, primitive == 8, input),
        #[cfg(feature = "aead")]
        10 | 11 => diff::aead(oracle, primitive, input),
        #[cfg(feature = "quic")]
        21 => diff::aead(oracle, primitive, input),
        #[cfg(feature = "x25519")]
        12 => diff::x25519(oracle, input),
        #[cfg(feature = "ed25519")]
        13 => diff::ed25519_sign(oracle, input),
        #[cfg(feature = "ed25519")]
        14 => diff::ed25519_verify(oracle, input),
        #[cfg(feature = "ml-kem")]
        15 => diff::ml_kem(oracle, input),
        #[cfg(feature = "ml-kem")]
        16 => diff::ml_kem_encapsulate(oracle, input),
        #[cfg(feature = "ml-kem")]
        17 => diff::ml_kem_decapsulate(oracle, input),
        #[cfg(feature = "ml-dsa")]
        18 => diff::ml_dsa_sign(oracle, input),
        #[cfg(feature = "ml-dsa")]
        19 => diff::ml_dsa_verify(oracle, input),
        #[cfg(feature = "composite")]
        20 => diff::composite(oracle, input),
        #[cfg(feature = "quic")]
        22 | 23 => diff::header_protection(oracle, primitive == 22, input),
        #[cfg(feature = "composite")]
        24 => diff::rsa_sign(oracle, input),
        #[cfg(feature = "composite")]
        25 => diff::rsa_verify(oracle, input),
        #[cfg(feature = "sealed")]
        26 => diff::xwing(oracle, input),
        #[cfg(feature = "outside")]
        27 => diff::rsa_outside(|n, m, s| oracle.rsa_2048_verify(n, m, s), input),
        #[cfg(feature = "outside")]
        28 => diff::rsa_outside(|n, m, s| oracle.rsa_3072_verify(n, m, s), input),
        #[cfg(feature = "outside")]
        29 => diff::rsa_outside(|n, m, s| oracle.rsa_4096_verify(n, m, s), input),
        _ => {}
    }
}

/// [`differential`]'s comparisons, one per primitive.
mod diff {
    #[allow(unused_imports, reason = "used by the families built")]
    use super::{Input, MAX_PLAINTEXT, MAX_XOF, Oracle};
    #[cfg(any(feature = "ed25519", feature = "ml-dsa"))]
    use crate::COMPOSITE_PREFIX;
    #[allow(unused_imports, reason = "used by the families built")]
    use crate::Error;

    /// `ours` equals the oracle's output, where it has one.
    #[allow(dead_code, reason = "used by the families built")]
    fn same<T: PartialEq>(theirs: Option<T>, ours: &T, what: &str) {
        if let Some(theirs) = theirs {
            assert!(theirs == *ours, "{what} differs from the oracle");
        }
    }

    #[cfg(feature = "sha2")]
    pub(super) fn sha2(oracle: &dyn Oracle, which: u8, m: &[u8]) {
        use crate::hash::{sha256, sha384, sha512};
        match which {
            0 => same(oracle.sha256(m), &sha256(m), "SHA-256"),
            1 => same(oracle.sha384(m), &sha384(m), "SHA-384"),
            _ => same(oracle.sha512(m), &sha512(m), "SHA-512"),
        }
    }

    #[cfg(feature = "sha3")]
    pub(super) fn sha3(oracle: &dyn Oracle, which: u8, mut input: Input<'_>) {
        use crate::hash::{sha3_256, shake256};
        if which == 3 {
            let m = input.rest();
            return same(oracle.sha3_256(m), &sha3_256(m), "SHA3-256");
        }
        let n = usize::from(input.u16()) % (MAX_XOF + 1);
        let m = input.rest();
        let (mut ours, mut theirs) = ([0; MAX_XOF], [0; MAX_XOF]);
        shake256(m, &mut ours[..n]);
        if oracle.shake256(m, &mut theirs[..n]).is_some() {
            assert!(ours[..n] == theirs[..n], "SHAKE256 differs from the oracle");
        }
    }

    #[cfg(feature = "sha2")]
    pub(super) fn hmac(oracle: &dyn Oracle, which: u8, mut input: Input<'_>) {
        use crate::mac::{hmac_sha256, hmac_sha384, hmac_sha512};
        let key = input.short();
        let m = input.rest();
        match which {
            5 => same(
                oracle.hmac_sha256(key, m),
                &hmac_sha256(key, m),
                "HMAC-SHA-256",
            ),
            6 => same(
                oracle.hmac_sha384(key, m),
                &hmac_sha384(key, m),
                "HMAC-SHA-384",
            ),
            _ => same(
                oracle.hmac_sha512(key, m),
                &hmac_sha512(key, m),
                "HMAC-SHA-512",
            ),
        }
    }

    #[cfg(feature = "sha2")]
    pub(super) fn hkdf(oracle: &dyn Oracle, sha256: bool, mut input: Input<'_>) {
        use crate::mac::{Prk256, Prk384, hkdf_sha256_extract, hkdf_sha384_extract};
        let (salt, ikm, info) = (input.short(), input.short(), input.short());
        let max = if sha256 {
            Prk256::MAX_OUTPUT
        } else {
            Prk384::MAX_OUTPUT
        };
        let n = usize::from(input.u16()) % (max + 1);
        let mut ours = [0; Prk384::MAX_OUTPUT];
        let mut theirs = [0; Prk384::MAX_OUTPUT];
        let (ours, theirs) = (&mut ours[..n], &mut theirs[..n]);
        let supported = if sha256 {
            hkdf_sha256_extract(Some(salt), ikm)
                .expand(info, ours)
                .expect("within 255 × HashLen");
            oracle.hkdf_sha256(salt, ikm, info, theirs)
        } else {
            hkdf_sha384_extract(Some(salt), ikm)
                .expand(info, ours)
                .expect("within 255 × HashLen");
            oracle.hkdf_sha384(salt, ikm, info, theirs)
        };
        if supported.is_some() {
            assert!(ours == theirs, "HKDF differs from the oracle");
        }
    }

    /// Sealing with ChaCha20-Poly1305 (10), AES-256-GCM (11) or, with the
    /// `quic` feature, AES-128-GCM (21).
    #[cfg(feature = "aead")]
    pub(super) fn aead(oracle: &dyn Oracle, which: u8, mut input: Input<'_>) {
        #[cfg(feature = "quic")]
        use crate::aead::Aes128GcmKey;
        use crate::aead::{Aes256GcmKey, ChaCha20Poly1305Key};
        /// Seals `pt` in `ours` under `$key`, opens it again into `back`,
        /// and returns the tag.
        macro_rules! seal_and_open {
            ($key:expr, $nonce:expr, $aad:expr, $ours:expr, $back:expr) => {{
                let (k, nonce, aad, ours, back) = ($key, $nonce, $aad, $ours, $back);
                let tag = k.seal_in_place(nonce, aad, ours).expect("sealable");
                back.copy_from_slice(ours);
                k.open_in_place(nonce, aad, back, &tag)
                    .expect("opens what it sealed");
                tag
            }};
        }
        let key: [u8; 32] = if which == 21 {
            let mut k = [0; 32];
            k[..16].copy_from_slice(&input.array::<16>());
            k
        } else {
            input.array()
        };
        #[cfg(feature = "quic")]
        let key_128: &[u8; 16] = key[..16].try_into().expect("16 of 32 octets");
        let nonce: [u8; 12] = input.array();
        let aad = input.short();
        let pt = input.rest();
        let pt = &pt[..pt.len().min(MAX_PLAINTEXT)];
        let mut ours = [0; MAX_PLAINTEXT];
        let mut their_ct = [0; MAX_PLAINTEXT];
        let mut back = [0; MAX_PLAINTEXT];
        let n = pt.len();
        ours[..n].copy_from_slice(pt);
        let (o, b, t) = (&mut ours[..n], &mut back[..n], &mut their_ct[..n]);
        let (tag, their_tag) = match which {
            10 => (
                seal_and_open!(ChaCha20Poly1305Key::from_bytes(&key), &nonce, aad, o, b),
                oracle.chacha20poly1305_seal(&key, &nonce, aad, pt, t),
            ),
            #[cfg(feature = "quic")]
            21 => (
                seal_and_open!(Aes128GcmKey::from_bytes(key_128), &nonce, aad, o, b),
                oracle.aes128gcm_seal(key_128, &nonce, aad, pt, t),
            ),
            _ => (
                seal_and_open!(Aes256GcmKey::from_bytes(&key), &nonce, aad, o, b),
                oracle.aes256gcm_seal(&key, &nonce, aad, pt, t),
            ),
        };
        assert!(back[..n] == *pt, "AEAD doesn't open what it sealed");
        if let Some(their_tag) = their_tag {
            assert!(
                their_tag == tag && their_ct[..n] == ours[..n],
                "AEAD differs from the oracle"
            );
        }
    }

    /// QUIC's AES-128 (`aes128`) or AES-256 header-protection mask.
    #[cfg(feature = "quic")]
    pub(super) fn header_protection(oracle: &dyn Oracle, aes128: bool, mut input: Input<'_>) {
        use crate::quic::{Aes128HeaderProtectionKey, Aes256HeaderProtectionKey, MASK_LEN};
        let (ours, theirs) = if aes128 {
            let key: [u8; 16] = input.array();
            let sample: [u8; 16] = input.array();
            (
                Aes128HeaderProtectionKey::from_bytes(&key).mask(&sample),
                oracle.aes128_ecb(&key, &sample),
            )
        } else {
            let key: [u8; 32] = input.array();
            let sample: [u8; 16] = input.array();
            (
                Aes256HeaderProtectionKey::from_bytes(&key).mask(&sample),
                oracle.aes256_ecb(&key, &sample),
            )
        };
        if let Some(block) = theirs {
            assert!(
                block[..MASK_LEN] == ours,
                "header-protection mask differs from the oracle"
            );
        }
    }

    #[cfg(feature = "x25519")]
    pub(super) fn x25519(oracle: &dyn Oracle, mut input: Input<'_>) {
        use crate::x25519::{X25519PublicKey, X25519SecretKey};
        let (k, u): ([u8; 32], [u8; 32]) = (input.array(), input.array());
        let sk = X25519SecretKey::from_seed(&k);
        // The public key comes from x25519-dalek's fixed-base path, apart
        // from the ladder below: it is X25519(k, 9) (RFC 7748, section
        // 6.1).
        let mut base = [0; 32];
        base[0] = 9;
        same(
            oracle.x25519(&k, &base),
            &sk.public_key().to_bytes(),
            "X25519 public key",
        );
        let pk = X25519PublicKey::from_bytes(&u).expect("every 32 octets are a key");
        let ours = sk.diffie_hellman(&pk);
        if let Some(theirs) = oracle.x25519(&k, &u) {
            match ours {
                Ok(s) => assert!(
                    s.as_bytes() == &theirs && theirs != [0; 32],
                    "X25519 differs from the oracle"
                ),
                Err(e) => assert!(
                    e == Error::NonContributory && theirs == [0; 32],
                    "X25519 refused a contributory exchange"
                ),
            }
        }
    }

    #[cfg(feature = "ed25519")]
    pub(super) fn ed25519_sign(oracle: &dyn Oracle, mut input: Input<'_>) {
        use crate::ed25519::Ed25519SigningKey;
        let seed: [u8; 32] = input.array();
        let m = input.rest();
        let key = Ed25519SigningKey::from_seed(&seed);
        let vk = key.verifying_key();
        let sig = key.sign(m);
        same(oracle.ed25519_public(&seed), &vk.to_bytes(), "Ed25519 key");
        same(
            oracle.ed25519_sign(&seed, m),
            &sig.to_bytes(),
            "Ed25519 signature",
        );
        let r = vk.verify(m, &sig);
        if m.starts_with(COMPOSITE_PREFIX) {
            assert!(r == Err(Error::Verification), "a prefixed message verified");
        } else {
            assert!(r == Ok(()), "an Ed25519 signature doesn't verify");
        }
    }

    #[cfg(feature = "ed25519")]
    pub(super) fn ed25519_verify(oracle: &dyn Oracle, mut input: Input<'_>) {
        use crate::ed25519::{Ed25519Signature, Ed25519VerifyingKey};
        let (pk, sig): ([u8; 32], [u8; 64]) = (input.array(), input.array());
        let m = input.rest();
        let ours = match (
            Ed25519VerifyingKey::from_bytes(&pk),
            Ed25519Signature::from_bytes(&sig),
        ) {
            (Ok(k), Ok(s)) => k.verify(m, &s).is_ok(),
            _ => false,
        };
        if ours {
            assert!(
                oracle.ed25519_verify(&pk, m, &sig) != Some(false),
                "Ed25519 verification laxer than the oracle"
            );
        }
    }

    #[cfg(feature = "ml-kem")]
    pub(super) fn ml_kem(oracle: &dyn Oracle, mut input: Input<'_>) {
        use crate::ml_kem::MlKem768DecapsulationKey;
        let (seed, m): ([u8; 64], [u8; 32]) = (input.array(), input.array());
        let dk = MlKem768DecapsulationKey::from_seed(&seed);
        let ek = dk.encapsulation_key().to_bytes();
        same(oracle.ml_kem_768_public(&seed), &ek, "ML-KEM key");
        let (ct, ss) = dk.encapsulation_key().encapsulate(&m);
        assert!(dk.decapsulate(&ct) == ss, "ML-KEM round trip");
        let (mut their_ct, mut their_ss) = ([0; 1088], [0; 32]);
        if let Some(ok) = oracle.ml_kem_768_encapsulate(&ek, &m, &mut their_ct, &mut their_ss) {
            assert!(
                ok && their_ct == ct.to_bytes() && &their_ss == ss.as_bytes(),
                "ML-KEM encapsulation differs from the oracle"
            );
        }
        if let Some(theirs) = oracle.ml_kem_768_decapsulate(&seed, &ct.to_bytes()) {
            assert!(&theirs == ss.as_bytes(), "ML-KEM decapsulation differs");
        }
    }

    #[cfg(feature = "ml-kem")]
    pub(super) fn ml_kem_encapsulate(oracle: &dyn Oracle, mut input: Input<'_>) {
        use crate::ml_kem::MlKem768EncapsulationKey;
        let (ek, m): ([u8; 1184], [u8; 32]) = (input.array(), input.array());
        let ours = MlKem768EncapsulationKey::from_bytes(&ek);
        let (mut their_ct, mut their_ss) = ([0; 1088], [0; 32]);
        let Some(ok) = oracle.ml_kem_768_encapsulate(&ek, &m, &mut their_ct, &mut their_ss) else {
            return;
        };
        match ours {
            Ok(key) => {
                assert!(ok, "the oracle refused a key that passed the modulus check");
                let (ct, ss) = key.encapsulate(&m);
                assert!(
                    their_ct == ct.to_bytes() && &their_ss == ss.as_bytes(),
                    "ML-KEM encapsulation differs from the oracle"
                );
            }
            Err(e) => assert!(
                !ok && e == Error::Modulus,
                "a key failed the modulus check that the oracle took"
            ),
        }
    }

    #[cfg(feature = "ml-kem")]
    pub(super) fn ml_kem_decapsulate(oracle: &dyn Oracle, mut input: Input<'_>) {
        use crate::ml_kem::{MlKem768Ciphertext, MlKem768DecapsulationKey};
        let (seed, ct): ([u8; 64], [u8; 1088]) = (input.array(), input.array());
        let ours = MlKem768DecapsulationKey::from_seed(&seed)
            .decapsulate(&MlKem768Ciphertext::from_bytes(&ct).expect("every 1,088 octets"));
        if let Some(theirs) = oracle.ml_kem_768_decapsulate(&seed, &ct) {
            assert!(&theirs == ours.as_bytes(), "ML-KEM decapsulation differs");
        }
    }

    #[cfg(feature = "ml-dsa")]
    pub(super) fn ml_dsa_sign(oracle: &dyn Oracle, mut input: Input<'_>) {
        use crate::ml_dsa::MlDsa65SigningKey;
        let (xi, rnd): ([u8; 32], [u8; 32]) = (input.array(), input.array());
        let ctx = input.short();
        let m = input.rest();
        let key = MlDsa65SigningKey::from_seed(&xi);
        let vk = key.verifying_key();
        same(oracle.ml_dsa_65_public(&xi), &vk.to_bytes(), "ML-DSA key");
        // ctx is at most 255 octets, so the only failure left is
        // rejection sampling running out, which FIPS 204 bounds away.
        let sig = match key.sign(m, ctx, &rnd) {
            Ok(sig) => sig,
            Err(e) => panic!("ML-DSA-65 signing failed: {e:?}"),
        };
        same(
            oracle.ml_dsa_65_sign(&xi, m, ctx, &rnd),
            &sig.to_bytes(),
            "ML-DSA signature",
        );
        let r = vk.verify(m, ctx, &sig);
        if m.starts_with(COMPOSITE_PREFIX) {
            assert!(r == Err(Error::Verification), "a prefixed message verified");
        } else {
            assert!(r == Ok(()), "an ML-DSA signature doesn't verify");
        }
    }

    #[cfg(feature = "ml-dsa")]
    pub(super) fn ml_dsa_verify(oracle: &dyn Oracle, mut input: Input<'_>) {
        use crate::ml_dsa::{MlDsa65Signature, MlDsa65VerifyingKey};
        let (pk, sig): ([u8; 1952], [u8; 3309]) = (input.array(), input.array());
        let ctx = input.context();
        let m = input.rest();
        let ours = match (
            MlDsa65VerifyingKey::from_bytes(&pk),
            MlDsa65Signature::from_bytes(&sig),
        ) {
            (Ok(k), Ok(s)) => k.verify(m, ctx, &s).is_ok(),
            _ => false,
        };
        if ours {
            assert!(
                oracle.ml_dsa_65_verify(&pk, m, ctx, &sig) != Some(false),
                "ML-DSA verification laxer than the oracle"
            );
        }
    }

    #[cfg(feature = "sealed")]
    pub(super) fn xwing(oracle: &dyn Oracle, mut input: Input<'_>) {
        use crate::xwing::{XWingCiphertext, XWingPublicKey, XWingSecretKey};
        let zeros = |octets: &[u8]| octets.iter().all(|&o| o == 0);
        let (sk, randomness): ([u8; 32], [u8; 64]) = (input.array(), input.array());
        let which = input.byte() % 3;
        let key = match XWingSecretKey::from_bytes(&sk) {
            Ok(key) => key,
            Err(e) => {
                assert!(e == Error::KeyGeneration && zeros(&sk), "X-Wing key: {e}");
                return;
            }
        };
        assert!(!zeros(&sk), "zeros taken as an X-Wing key");
        let own = key.public_key();
        same(
            oracle.xwing_public(&sk),
            &own.to_bytes(),
            "X-Wing public key",
        );
        let (own_ct, own_ss) = match own.encapsulate(&randomness) {
            Ok(both) => both,
            Err(e) => {
                assert!(
                    e == Error::KeyGeneration
                        && (zeros(&randomness[..32]) || zeros(&randomness[32..])),
                    "X-Wing encapsulation to its own key: {e}"
                );
                return;
            }
        };
        assert!(
            !zeros(&randomness[..32]) && !zeros(&randomness[32..]),
            "X-Wing encapsulated with zeros"
        );
        assert!(key.decapsulate(&own_ct) == Ok(own_ss), "X-Wing round trip");

        // Whether the oracle's X25519 gives an all-zero secret, which it
        // must exactly when ours was refused.
        let flat = |k: &[u8], u: &[u8]| {
            let (k, u) = (k.try_into().expect("32"), u.try_into().expect("32"));
            oracle.x25519(k, u).map(|s| zeros(&s))
        };
        let to: [u8; 1216] = if which == 1 {
            input.array()
        } else {
            own.to_bytes()
        };
        let (mut their_ct, mut their_ss) = ([0; 1120], [0; 32]);
        let took = oracle.xwing_encapsulate(&to, &randomness, &mut their_ct, &mut their_ss);
        match XWingPublicKey::from_bytes(&to).map(|k| k.encapsulate(&randomness)) {
            Err(e) => assert!(
                e == Error::Modulus && took != Some(true),
                "an X-Wing key failed the modulus check that the oracle took"
            ),
            Ok(Err(e)) => assert!(
                e == Error::NonContributory
                    && took != Some(false)
                    && flat(&randomness[32..], &to[1184..]) != Some(false),
                "X-Wing encapsulation refused: {e}"
            ),
            Ok(Ok((ct, ss))) => {
                assert!(
                    flat(&randomness[32..], &to[1184..]) != Some(true),
                    "X-Wing took an all-zero X25519 secret"
                );
                if let Some(took) = took {
                    assert!(
                        took && their_ct == ct.to_bytes() && &their_ss == ss.as_bytes(),
                        "X-Wing encapsulation differs from the oracle"
                    );
                }
            }
        }

        let ct: [u8; 1120] = if which == 2 {
            input.array()
        } else {
            own_ct.to_bytes()
        };
        let mut expanded = [0; 96];
        crate::hash::shake256(&sk, &mut expanded);
        let theirs = oracle.xwing_decapsulate(&sk, &ct);
        let flat = flat(&expanded[64..], &ct[1088..]);
        let ct = XWingCiphertext::from_bytes(&ct).expect("every 1,120 octets");
        match key.decapsulate(&ct) {
            Ok(ss) => {
                assert!(flat != Some(true), "X-Wing took an all-zero X25519 secret");
                same(theirs, ss.as_bytes(), "X-Wing decapsulation");
            }
            Err(e) => assert!(
                e == Error::NonContributory && flat != Some(false),
                "X-Wing decapsulation refused: {e}"
            ),
        }
    }

    /// One of the pinned RSA keys, picked by an octet.
    #[cfg(feature = "composite")]
    fn rsa_key(which: u8) -> &'static [u8; 384] {
        &super::RSA_KEYS[usize::from(which) % super::RSA_KEYS.len()]
    }

    #[cfg(feature = "composite")]
    pub(super) fn rsa_sign(oracle: &dyn Oracle, mut input: Input<'_>) {
        use crate::rsa::RsaSigningKey;
        let key = RsaSigningKey::from_primes(rsa_key(input.byte())).expect("a pinned key");
        let (salt, blinding): ([u8; 32], [u8; 48]) = (input.array(), input.array());
        let m = input.rest();
        let vk = key.public_key();
        let sig = match key.sign(m, &salt, &blinding) {
            Ok(sig) => sig,
            Err(e) => panic!("RSA signing failed: {e:?}"),
        };
        same(
            oracle.rsa_3072_sign(&vk.modulus(), &key.private_exponent(), &salt, m),
            &sig,
            "RSA signature",
        );
        assert!(
            vk.verify(m, &sig) == Ok(()),
            "an RSA signature doesn't verify"
        );
    }

    #[cfg(feature = "composite")]
    pub(super) fn rsa_verify(oracle: &dyn Oracle, mut input: Input<'_>) {
        use crate::rsa::{PUBLIC_KEY_LEN, RsaPublicKey};
        let (n, sig): ([u8; 384], [u8; 384]) = (input.array(), input.array());
        let m = input.rest();
        // The one DER form around the modulus (RFC 8017, appendix A.1.1).
        let mut der = [0; PUBLIC_KEY_LEN];
        der[..9].copy_from_slice(&[0x30, 0x82, 0x01, 0x8a, 0x02, 0x82, 0x01, 0x81, 0x00]);
        der[9..393].copy_from_slice(&n);
        der[393..].copy_from_slice(&[0x02, 0x03, 0x01, 0x00, 0x01]);
        let ours = match RsaPublicKey::from_der(&der) {
            Ok(key) => {
                assert!(key.to_der() == der, "RSA key doesn't re-encode");
                key.verify(m, &sig).is_ok()
            }
            Err(e) => {
                assert!(e == Error::Encoding, "undocumented refusal {e:?}");
                false
            }
        };
        same(
            oracle.rsa_3072_verify(&n, m, &sig),
            &ours,
            "RSA verification",
        );
    }

    /// PSS verification with a key from outside the realm, whose modulus
    /// has `N` octets.
    #[cfg(feature = "outside")]
    pub(super) fn rsa_outside<const N: usize>(
        oracle: impl Fn(&[u8; N], &[u8], &[u8; N]) -> Option<bool>,
        mut input: Input<'_>,
    ) {
        use crate::outside::rsa::RsaVerifyingKey;
        let (n, sig): ([u8; N], [u8; N]) = (input.array(), input.array());
        let m = input.rest();
        let ours = match RsaVerifyingKey::from_modulus(&n) {
            Ok(key) => key.verify_pss(m, &sig).is_ok(),
            Err(e) => {
                assert!(e == Error::Encoding, "undocumented refusal {e:?}");
                false
            }
        };
        same(oracle(&n, m, &sig), &ours, "outside RSA verification");
    }

    #[cfg(feature = "composite")]
    pub(super) fn composite(oracle: &dyn Oracle, mut input: Input<'_>) {
        use crate::composite::{
            CompositeSignature, CompositeSigningKey, LABEL, MAX_CONTEXT, PREFIX, PRIVATE_KEY_LEN,
            RANDOMNESS_LEN,
        };
        use crate::hash::sha512;
        use crate::ml_dsa::{SIGNATURE_LEN, VERIFYING_KEY_LEN};
        let ml_seed: [u8; 32] = input.array();
        let primes = rsa_key(input.byte());
        let rnd: [u8; RANDOMNESS_LEN] = input.array();
        let ctx = input.context();
        let m = input.rest();
        let mut octets = [0; PRIVATE_KEY_LEN];
        octets[..32].copy_from_slice(&ml_seed);
        octets[32..].copy_from_slice(primes);
        let key = CompositeSigningKey::unchecked(&octets).expect("a pinned RSA key");
        let vk = key.verifying_key().to_bytes();
        same(
            oracle.ml_dsa_65_public(&ml_seed),
            &vk[..VERIFYING_KEY_LEN].try_into().expect("1,952 octets"),
            "composite ML-DSA key",
        );
        let rsa = key.rsa();
        let modulus = rsa.public_key().modulus();
        assert!(
            vk[VERIFYING_KEY_LEN..] == rsa.public_key().to_der(),
            "the composite's RSA key isn't the pinned one"
        );
        let (hedge, rest) = rnd.split_at(32);
        let (salt, blinding) = rest.split_at(32);
        let zero = [hedge, salt, blinding]
            .iter()
            .any(|part| part.iter().all(|&o| o == 0));
        let hedge: &[u8; 32] = hedge.try_into().expect("32 octets");
        let salt: &[u8; 32] = salt.try_into().expect("32 octets");
        let signed = key.sign(m, ctx, &rnd);
        if ctx.len() > MAX_CONTEXT {
            assert!(
                signed == Err(Error::ContextTooLong),
                "composite signing took a long context"
            );
            return;
        }
        let sig = match signed {
            Ok(sig) => sig.to_bytes(),
            // A part of rnd that is all zeros (rule 3). ctx is at most 255
            // octets, and rejection sampling running out is bounded away
            // (FIPS 204), so nothing else is refused.
            Err(e) => {
                assert!(
                    e == Error::SigningFailed && zero,
                    "composite signing refused: {e}"
                );
                return;
            }
        };
        assert!(!zero, "randomness with an all-zero part signed");
        let ours = key.verifying_key();
        assert!(
            CompositeSignature::from_bytes(&sig).and_then(|s| ours.verify(m, ctx, &s)) == Ok(()),
            "a composite signature doesn't verify"
        );
        // M′ = Prefix ‖ Label ‖ len(ctx) ‖ ctx ‖ SHA-512(M), built here
        // (RFC 10073, section 2.2). ctx is at most 255 octets.
        let ph = oracle.sha512(m).unwrap_or_else(|| sha512(m));
        let mut buf = [0u8; 32 + 34 + 1 + MAX_CONTEXT + 64];
        let mut n = 0;
        for part in [
            &PREFIX[..],
            &LABEL[..],
            &[u8::try_from(ctx.len()).expect("a short context")][..],
            ctx,
            &ph[..],
        ] {
            buf[n..n + part.len()].copy_from_slice(part);
            n += part.len();
        }
        let mp = &buf[..n];
        same(
            oracle.ml_dsa_65_sign(&ml_seed, mp, LABEL, hedge),
            &sig[..SIGNATURE_LEN].try_into().expect("3,309 octets"),
            "composite ML-DSA half",
        );
        same(
            oracle.rsa_3072_sign(&modulus, &rsa.private_exponent(), salt, mp),
            &sig[SIGNATURE_LEN..].try_into().expect("384 octets"),
            "composite RSA half",
        );
        // The verifier isn't laxer: one bit flipped, in the ML-DSA-65
        // half when rnd's first four octets are even and the RSA half when
        // odd, at the bit they pick there. The composite's verifier
        // accepts it exactly when the oracle accepts both halves over M′.
        let pick = u32::from_be_bytes([rnd[0], rnd[1], rnd[2], rnd[3]]);
        let (start, len) = if pick & 1 == 0 {
            (0, SIGNATURE_LEN)
        } else {
            (SIGNATURE_LEN, sig.len() - SIGNATURE_LEN)
        };
        let bit = usize::try_from(pick >> 1).expect("a u32 fits a usize") % (len * 8);
        let mut bad = sig;
        bad[start + bit / 8] ^= 1 << (bit % 8);
        let (ml, pss) = bad.split_at(SIGNATURE_LEN);
        if let (Some(ml_ok), Some(rsa_ok)) = (
            oracle.ml_dsa_65_verify(
                vk[..VERIFYING_KEY_LEN].try_into().expect("1,952 octets"),
                mp,
                LABEL,
                ml.try_into().expect("3,309 octets"),
            ),
            oracle.rsa_3072_verify(&modulus, mp, pss.try_into().expect("384 octets")),
        ) {
            let r = CompositeSignature::from_bytes(&bad).and_then(|s| ours.verify(m, ctx, &s));
            assert!(
                r.is_ok() == (ml_ok && rsa_ok),
                "composite verification differs from the oracle"
            );
            if let Err(e) = r {
                assert!(
                    e == Error::Encoding || e == Error::Verification,
                    "undocumented refusal {e:?}"
                );
            }
        }
    }
}
