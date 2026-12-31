// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! How a node's stored keys are sealed under a passphrase that a person
//! types at each start.
//!
//! One passphrase opens two things in the root record of the store:
//!
//! - **The disk's [`lock`],** which has the key that the object store encrypts
//!   its whole volume with. The boot stub asks for the passphrase and opens
//!   it (`aspis-unlock`), and the storage server makes one for a new volume.
//!   The storage server gets the volume's key in a page of its own
//!   ([`disk`]). ADR 0097 has the design.
//! - **The genesis [`slot`],** the key service's record, which has the node's
//!   identity key and the wrapping keys of all other stored keys. The key
//!   service opens and writes it, with a key that comes to it in a page of
//!   its own ([`slot::SlotPage`]). This page holds the exact format of its
//!   seal. **It is a library so far:** the key service, which only test
//!   images have, stores its slot in the open (C25).
//!
//! The two have different keys. The disk's key opens nothing in the slot (ADR
//! 0077, rule 4), and the slot's key doesn't open the disk.
//!
//! # With and without a heap
//!
//! | Feature | Has | For |
//! |---|---|---|
//! | `passphrase`, a default | Everything. It needs a heap | The boot stub |
//! | None | [`slot`], [`lock`], [`disk`] and [`page`]. They work on octets that the caller has | The storage server, which has no heap, and the key service, which needs no Argon2 |
//!
//! # The keys
//!
//! Each has 32 octets.
//!
//! | Key | Made from | Used for |
//! |---|---|---|
//! | [`UnlockKey`] | Argon2id (RFC 9106) of the passphrase, 16 octets of salt and the [`cost`] | The next two |
//! | [`DiskWrappingKey`], one for each lock | SHA3-256 of the unlock key, with the lock's step | The volume key, in the [`lock`] |
//! | [`SlotKey`](slot::SlotKey), one for each lock | SHA3-256 of the unlock key, with the lock's step | `iv` and the body keys |
//! | Body key, one for each sealed record | SHA3-256 of the slot key, with `iv` | `body` |
//!
//! The hash is SHA3-256 (FIPS 202), as ADR 0003, rule 3 has it for what ASPIS
//! defines. It is taken once, over a label in ASCII with one zero octet at its
//! end, and what follows. The disk wrapping key's is `aspis-seal/1 disk
//! wrapping key`, 0, the unlock key (32 octets), the lock's step (16), and
//! those of the slot are below.
//!
//! Each label fixes the length of all that follows it but the last part, so
//! no two inputs can be read as each other. No label holds a zero octet before
//! its end, so none is the start of another. A second wrap of the unlock key,
//! such as one under a recovery key, would have a label of its own. None
//! exists.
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
//! **It isn't bound to time.** Each slot that was ever sealed under this lock
//! opens, with a right tag, until the passphrase changes. An older one can
//! hold a key that was destroyed since. So a right tag doesn't show that the
//! slot is the newest, and noticing an old one is the store's and the key
//! service's business. Whoever has the slot key, as in an opened copy of the
//! key service's memory after a crash, can open and make every slot of this
//! lock, later ones too.
//!
//! **What somebody with only the disk sees:**
//!
//! - whether the slots of two copies of the disk are the same;
//! - the exact length of the contents, since nothing is added to hide it, and
//!   so roughly how many keys and former identities the node has. Two copies
//!   from different days can show that a key was made or destroyed;
//! - the emergency key, which is the same on the nodes of one realm, and so
//!   links them;
//! - the lock's salt and cost, so they can test guesses of the passphrase, at
//!   the cost of one Argon2id each. The slot makes that neither cheaper nor
//!   dearer.
//!
//! **No nonce is drawn, and none can be used twice.** The body key is made
//! from `iv`, and `iv` from everything that is sealed. So each record has a
//! key of its own, and the nonce of zeros is used once under it. This holds
//! for two copies of one machine too, which could draw the same random
//! number, and for a machine that has no random numbers. Both parts of the
//! record are in `iv`. With the contents alone, two records that differ in
//! the open part would share a body key, and two tags under one key of
//! Poly1305 let somebody forge a third. (RFC 8439, section 4 has what else a
//! repeated nonce gives away.) What it costs: the same record sealed twice
//! gives the same octets.
//!
//! **What is a standard here and what isn't.** SHA3-256 (FIPS 202) and
//! ChaCha20-Poly1305 are, and Argon2id is RFC 9106's. How they are put
//! together is ASPIS's own. It follows the idea of a synthetic
//! initialization vector (RFC 5297), but it isn't AES-SIV, and nobody outside
//! ASPIS has reviewed it. RFC 5297 checks the vector after decrypting. Here
//! ChaCha20-Poly1305 has a tag already, under a key that is made from `iv`, so
//! `iv` isn't computed again.
//!
//! # What a hostile lock can ask for
//!
//! [`Lock::judge`](lock::Lock::judge) checks format, method and cost, in that
//! order, and gives the only form of a cost that memory can be reserved for.
//! A cost outside 64 MiB to 1 GiB and 1 to 10 passes never gets that far. The
//! slot has no cost of its own, since one derivation opens both.
//!
//! # Secrets
//!
//! Key types and the typed [`Phrase`] clear themselves on drop, compare in
//! constant time, and print `..`. They live on the heap, so moving one leaves
//! no copy on the stack. The unlock key gives its octets to nobody. The keys
//! of [`lock`] and [`slot`] are the exception: they are references to octets
//! that lie in a page, or where a server keeps them, whose holder clears them.
//!
//! The boot stub has no process isolation, so its old stack counts as
//! readable. Every operation that uses a key therefore overwrites the stack
//! below it: [`STACK`] octets, and
//! [`aspis_crypto::argon2::STACK`] after a derivation. SHA3-256 would
//! otherwise leave the unlock key there, which opens every slot and lock of
//! that passphrase and salt without a guess. It would leave a short record's
//! contents too. `crates/rt/tests/seal_secrets.rs` searches the used stack,
//! and the heap memory that was freed.
//!
//! **What isn't cleared:** registers, which can hold pieces of a key until
//! later code uses them or an interrupt stores them; the passphrase's single
//! characters on their way from the console to the [`Phrase`]; what the caller
//! copies out of a page; the contents of an opened slot, which lie in the
//! caller's own place; and the page itself, which its holder clears.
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
mod error;
pub mod kept;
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
pub use error::Error;
#[cfg(feature = "passphrase")]
pub use keys::{DiskWrappingKey, HeldSlotKey, UnlockKey};
#[cfg(feature = "passphrase")]
pub use phrase::Phrase;
pub use shared::{KEY_LEN, Nonce, STACK, Salt, Step};
