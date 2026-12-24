// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! How a node's stored keys are sealed under a passphrase that a person
//! types at each start.
//!
//! The boot stub asks for the passphrase and opens the disk's [`lock`]
//! (`aspis-unlock`), and the storage server makes one for a new volume. **No
//! node has a key service yet,** so nothing on a node seals the slot below so
//! far (C25). ADR 0097 has the design of the disk's part. The slot's envelope
//! has no record of its own yet, so this page holds its exact format.
//!
//! What is sealed is one record, the genesis slot of the store, which holds
//! the wrapping keys of all other stored keys. The boot stub asks for the
//! passphrase and opens the slot's data key. The key service opens and
//! writes the slot's contents. The stub hands it what it needs in one
//! [`page`].
//!
//! The same passphrase opens the disk's [`lock`], which has the key that the
//! object store encrypts its whole volume with. The storage server gets that
//! key in a page of its own ([`disk`]).
//!
//! # With and without a heap
//!
//! | Feature | Has | For |
//! |---|---|---|
//! | `passphrase`, a default | Everything. It needs a heap | The boot stub, the key service |
//! | None | [`lock`], [`disk`], and what both kinds of [`page`] share. They work on octets that the caller has | The storage server, which has no heap |
//!
//! # The keys
//!
//! Each has 32 octets.
//!
//! | Key | Made from | Used for |
//! |---|---|---|
//! | [`UnlockKey`] | Argon2id (RFC 9106) of the passphrase, 16 octets of salt and the [`cost`] | The next one |
//! | [`WrappingKey`], one for each envelope | SHA3-256 of the unlock key, with the envelope's step | `wrapped_key` |
//! | [`DiskWrappingKey`], one for each lock | SHA3-256 of the unlock key, with the lock's step | The volume key, in the [`lock`] |
//! | [`DataKey`] | Random octets | The next two |
//! | Body key | SHA3-256 of the data key | `body` |
//! | Mark key | SHA3-256 of the data key | `mark` |
//!
//! The hash is SHA3-256 (FIPS 202), as ADR 0003, rule 3 has it for what ASPIS
//! defines. It is taken once, over a label in ASCII with one zero octet at its
//! end, and what follows:
//!
//! | Derived | SHA3-256 of |
//! |---|---|
//! | Wrapping key | `aspis-seal/1 wrapping key`, 0, the unlock key (32 octets), the step (16) |
//! | Disk wrapping key | `aspis-seal/1 disk wrapping key`, 0, the unlock key (32), the lock's step (16) |
//! | Body key | `aspis-seal/1 body key`, 0, the data key (32) |
//! | Mark key | `aspis-seal/1 mark key`, 0, the data key (32) |
//!
//! Each label fixes the length of what follows it, so no two inputs can be
//! read as each other.
//!
//! No label holds a zero octet before its end, so none is the start of
//! another. The disk's keys have labels of their own, and so would a second
//! wrap of the unlock key, such as one under a recovery key. None exists.
//!
//! # The sealed slot
//!
//! The [`slot`] is one record in the root record of the store, which the key
//! service alone reads. Five fields are on the disk. The first three are the
//! *open part*, which anybody with the disk can read:
//!
//! | Field | Octets | What it is |
//! |---|---|---|
//! | `format` | 2 | 1 |
//! | `sealing` | 1 | 1: under a passphrase, as below. Another method gets another number |
//! | `emergency` | 1,216, or none | the public key that copies of crashed servers are encrypted to |
//! | `iv` | 32 | made from the contents |
//! | `body` | 16 to 6,600 | the contents, encrypted, then a tag of 16 |
//!
//! Each derivation is SHA3-256, once, over a label in ASCII with one zero
//! octet at its end, and what follows:
//!
//! | Derived | SHA3-256 of |
//! |---|---|
//! | Slot key | `aspis-seal/1 slot key`, 0, the unlock key (32 octets), the step of the disk's lock (16) |
//! | `iv` | `aspis-seal/1 slot iv`, 0, the slot key (32), SHA3-256 of the open part (32), the contents |
//! | Body key | `aspis-seal/1 slot body key`, 0, the slot key (32), `iv` (32) |
//!
//! `body` is ChaCha20-Poly1305 (RFC 8439) of the contents under the body key,
//! with a nonce of 12 zeros. The associated data is `aspis-seal/1 slot`, 0,
//! and SHA3-256 of the open part (32). The tag follows the ciphertext.
//!
//! **What the caller must hand in as the open part.** This crate knows no
//! encoding of the record. It takes octets, and it is the caller's duty that
//! they bind each field that lies in the open: the whole encoded record, with
//! `iv` as 32 zeros and `body` empty. The caller also refuses a `format` or a
//! `sealing` that it doesn't know, before it uses a key.
//!
//! **What it is bound to:**
//!
//! | To | By |
//! |---|---|
//! | The volume and its lock | The step, which is new for each lock, and the unlock key, which has the lock's salt |
//! | The use | The labels. The disk's wrapping key has another one |
//! | Format, method, emergency key | The open part, in the tag and in `iv` |
//!
//! That the contents are this node's own is for the key service to check,
//! inside.
//!
//! **No nonce is drawn, and none can be used twice.** The body key is made
//! from `iv`, and `iv` from everything that is sealed. So each record has a
//! key of its own, and the nonce of zeros is used once under it. This holds
//! for two copies of one machine too, which could draw the same random
//! number, and for a machine that has no random numbers. Both parts of the
//! record are in `iv`: with the contents alone, two records that differ in
//! the open part would share a key, and two tags under one key and nonce let
//! somebody forge a third (RFC 8439, section 4). What it costs: the same record
//! sealed twice gives the same octets, so whoever has two copies of the disk
//! sees whether the slot is the same.
//!
//! **What is a standard here and what isn't.** SHA3-256 (FIPS 202) and
//! ChaCha20-Poly1305 are, and Argon2id is RFC 9106's. How they are put
//! together is ASPIS's own. It follows the idea of a synthetic
//! initialization vector (RFC 5297), but it isn't AES-SIV, and nobody outside
//! ASPIS has reviewed it. RFC 5297 checks the vector after decrypting. Here
//! ChaCha20-Poly1305 has a tag already, under a key that is made from `iv`, so
//! `iv` isn't computed again.
//!
//! No node seals its slot yet: the key's way from the boot stub and the
//! record itself are still to come (C25).
//!
//! # The envelope
//!
//! Both layers are ChaCha20-Poly1305 (RFC 8439), with the tag after the
//! ciphertext.
//!
//! | Field | Key and nonce | Associated data |
//! |---|---|---|
//! | `wrapped_key`, 48 octets | The wrapping key, `key_nonce` | `aspis-seal/1 wrapped key`, 0, then format (2 octets), method (1), memory in KiB (4), passes (4), salt (16) and step (16), big-endian |
//! | `body`, 16 to 7,900 octets | The body key, `nonce` | `aspis-seal/1 body`, 0, then the record |
//!
//! `mark`, 32 octets, says that the identity must be renewed. It is SHA3-256
//! of `aspis-seal/1 mark`, 0, the mark key (32 octets) and the record. SHA-3
//! needs no HMAC around it for this: its digest gives nobody a state to go on
//! hashing from. It needs no nonce, so it can be set when no random numbers can be had. That somebody
//! takes it away can't be noticed: what is left is the older record.
//!
//! The format is 1 and the method, a passphrase, is 1.
//!
//! **What the caller must hand in as the record.** This crate knows no
//! encoding of the whole record. It takes octets, and it is the caller's
//! duty that they bind every other field:
//!
//! - for [`seal_body`] and [`open_body`], the encoded record with `body`
//!   empty and without `mark`, so the whole [`Head`] and `nonce` are in it;
//! - for [`mark`] and [`check_mark`], the encoded record as it is stored,
//!   with its `body`, but without `mark`.
//!
//! A `nonce` must never be used twice under one data key. The caller draws
//! 12 random octets for each write.
//!
//! # A new data key at each start
//!
//! The stub makes the next envelope's wrapping key too, from the unlock key
//! it has in hand and a new step. The key service's first write of a boot
//! goes into that envelope, under a new data key ([`Next::wrap`]). So a data
//! key that leaks once doesn't open what is stored after the next start.
//!
//! # What a hostile record can ask for
//!
//! [`Head::judge`] checks format, method and cost, in that order, and gives
//! the only form of a cost that memory can be reserved for. A cost outside
//! 64 MiB to 1 GiB and 1 to 10 passes never gets that far.
//!
//! # Secrets
//!
//! Key types and the typed [`Phrase`] clear themselves on drop, compare in
//! constant time, and print `..`. They live on the heap, so moving one leaves
//! no copy on the stack. The unlock key gives its octets to nobody. The keys
//! of [`lock`] are the exception: they are references to octets that lie in
//! a page, whose holder clears them.
//!
//! The boot stub has no process isolation, so its old stack counts as
//! readable. Every operation that uses a key therefore overwrites the stack
//! below it: [`STACK`] octets, and
//! [`aspis_crypto::argon2::STACK`] after a derivation. SHA3-256 would
//! otherwise leave the unlock key there, which opens every envelope of that
//! passphrase without a guess. `crates/rt/tests/seal_secrets.rs`
//! searches the used stack, and the heap memory that was freed.
//!
//! **What isn't cleared:** registers, which can hold pieces of a key until
//! later code uses them or an interrupt stores them; the passphrase's single
//! characters on their way from the console to the [`Phrase`]; what the caller
//! copies out of a [`page`] or an opened body; and the page itself, which its
//! holder clears.
//!
//! # The feature `testing`
//!
//! It adds a cost of 256 KiB and one pass, which protects nothing, so that
//! tests are fast. `cargo xtask lint` refuses a product manifest that turns
//! it on.

#![no_std]
#![forbid(unsafe_code)]

#[cfg(feature = "passphrase")]
extern crate alloc;
// The unit tests run on the host, with std.
#[cfg(test)]
extern crate std;

#[cfg(feature = "passphrase")]
pub mod cost;
#[cfg(feature = "crash")]
pub mod crash;
pub mod disk;
#[cfg(feature = "passphrase")]
pub mod envelope;
mod error;
#[cfg(feature = "passphrase")]
pub mod keys;
pub mod lock;
pub mod page;
#[cfg(feature = "passphrase")]
pub mod phrase;
#[cfg(feature = "passphrase")]
pub mod prompt;
mod shared;
pub mod slot;

#[cfg(feature = "passphrase")]
pub use cost::SealCost;
#[cfg(feature = "passphrase")]
pub use envelope::{Head, Judged, Next, check_mark, mark, open_body, seal_body};
pub use error::Error;
#[cfg(feature = "passphrase")]
pub use keys::{DataKey, DiskWrappingKey, HeldSlotKey, UnlockKey, WrappingKey};
#[cfg(feature = "passphrase")]
pub use phrase::Phrase;
pub use shared::{KEY_LEN, Nonce, STACK, Salt, Step};
