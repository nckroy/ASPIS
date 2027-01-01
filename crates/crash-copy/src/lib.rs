// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Encrypted copies of a crashed server's memory.
//!
//! **Nothing on a node uses this crate yet.** It is the host part of the work:
//! no node makes a copy so far. When a server crashes, a program of its own,
//! the *copier*, is to write its registers and memory into a region of RAM that
//! survives a reset, and from there into [eschatology](#eschatology), the
//! partition of the disk that is set aside for the copies. ADR 0098 has the
//! design, and this page the exact format.
//!
//! A copy is encrypted to public keys alone, so nothing on the node can open
//! it. There can be two: the *administrator's*, whose secret key follows from
//! the node's passphrase (`aspis_seal::crash`), and the *emergency* key, whose
//! secret key is to be in the root key's file. Either opens the whole copy.
//!
//! # One copy
//!
//! Numbers are big-endian. A copy takes one *place* of 8,388,608 octets (8
//! MiB), and lies in it as follows, in the region as on the disk:
//!
//! | Octets | What |
//! |---|---|
//! | 0 to 4,095 | The head's page |
//! | from 4,096 | The body: 1 to 127 pieces, one behind the other. Piece *i* begins at 4,096 + *i* × 65,552 |
//!
//! ## The head's page
//!
//! | Octets | What |
//! |---|---|
//! | 0 to 3 | The head's length in octets |
//! | from 4 | The head: a `crash_head` of `aspis.crash.record/1`, in its one encoding |
//! | up to 4,055 | Zeros |
//! | 4,056 to 4,063 | On a disk, the copy's number in the disk's order ([`places`]). In the region, zeros |
//! | 4,064 to 4,095 | SHA3-256 of the 4,064 octets before |
//!
//! The longest head has 2,565 octets, and there is room for 4,052. A page of
//! zeros is an empty place. The first three octets of the head are the format,
//! 1, and the method, 1. A reader looks at them once the page's hash is right,
//! and before anything else. So a later format keeps the page and these three
//! octets.
//!
//! Beyond what the types say, a head is damaged if
//!
//! - its sequence number is 2^63 or more;
//! - the server's name is empty;
//! - its time has 10^9 nanoseconds or more;
//! - the lengths don't agree: a core file of *n* octets has *n* / 65,536
//!   pieces, rounded up, from 1 to 127, and a body of *n* + 16 × that many;
//! - it has no key, a key twice, or the emergency key before the
//!   administrator's;
//! - a `wrapped` hasn't 48 octets.
//!
//! ## The body
//!
//! The inside is the core file that `aspis-core-dump` writes, of at most 127 ×
//! 65,536 octets, cut into pieces of 65,536. The last can be shorter. Each is
//! encrypted by itself, with its tag of 16 octets behind it. The body's hash in
//! the head is the SHA3-256 of the encrypted pieces with their tags, in their
//! order.
//!
//! ## The keys
//!
//! `||` joins octets, and each label is 16 octets of ASCII without an end mark.
//!
//! ```text
//! secrets   = SHAKE256( "aspis-crash1-drw" || 32 random octets
//!                       || length of the server's name (1) || the name, and zeros up to 32 octets
//!                       || run (4) || sequence number (8) || the clock's count (8) ), 160 octets
//!           = the copy's key (32) || X-Wing's 64 random octets for the administrator's key
//!                                 || 64 for the emergency key
//! wrap key  = SHA3-256( "aspis-crash1-wrp" || the kind of key pair (1) || X-Wing's shared secret (32) )
//! wrapped   = ChaCha20-Poly1305( the wrap key, nonce: 12 zeros, associated data: A, text: the copy's key )
//! piece i   = ChaCha20-Poly1305( the copy's key, nonce: i (8) || 0, 0, 0 || 1 for the last piece, else 0,
//!                                associated data: none, text: the piece )
//! ```
//!
//! *A* is the head's own octets, encoded with each `wrapped` empty. So the tag
//! of each `wrapped` covers every other field: the lengths, the other key
//! pair's ciphertext and the body's hash too. **It doesn't cover the other key
//! pair's `wrapped`.** Whoever changes that one takes the copy away from the
//! other key alone, and this one opens it as before. Nor does it cover the
//! number in the disk's order, which the head's page has beside the head.
//!
//! - **X-Wing** (`aspis_crypto::xwing`) is ML-KEM-768 with X25519, the pair of
//!   ADR 0003, rule 1. It follows an Internet-Draft, not a standard.
//! - **The nonces.** A wrap key and a copy's key are used for one copy alone.
//!   Each piece has a number, and the last one says so. So no piece can be
//!   moved, dropped or doubled, and none can be added.
//! - **The random octets** come from the entropy service, are used once, and
//!   are never zeros ([`derive::Spare`]). They are drawn before anything
//!   crashes, since the entropy service may be what crashes. The rest of the
//!   input is there for a virtual machine whose saved state is started twice:
//!   both machines have the same octets for up to a minute. They make the same
//!   key only if they crash the same run of the same server at the same tick of
//!   the clock.
//!
//! **A copy proves nothing.** Its keys are public ones, so anybody who can
//! write the disk can make one.
//!
//! # Eschatology
//!
//! That is the name of the partition of a node's disk that is set aside for the
//! copies. It has a type GUID of its own (`Guid::ASPIS_ESCHATOLOGY` in
//! `aspis-gpt`) and lies outside the encrypted store, so a copy can be written
//! while storage is dead.
//!
//! | Octets | What |
//! |---|---|
//! | 0 to 1,048,575 | The partition's own head |
//! | from 1,048,576 | The places, one behind the other, 1 to 64, as many as fit. Place *i* begins at 1,048,576 + *i* × 8,388,608 |
//!
//! So 16 places take 129 MiB and 64 take 513 MiB. What is left behind the last
//! place isn't used. The region in RAM is one place by itself, without such a
//! head. Which place a copy takes, in what order it is written, and what a
//! start finds after a cut: [`places`].
//!
//! ## The partition's head
//!
//! It is one page of 4,096 octets, kept twice: at octet 0 and at octet 524,288.
//! The rest of the first MiB isn't used. Each change goes to both, one after the
//! other: [`eschatology`].
//!
//! | Octets | What |
//! |---|---|
//! | 0 to 10 | `eschatology`, in ASCII |
//! | 11 | The format of the page, 1 |
//! | 12 to 15 | For how many days copies are kept: 7 to 3,650, or 0 if no number is known |
//! | 16 to 23 | The head's number. The next page to be written has one more, and after 2^64 - 1 comes 0 |
//! | 24 to 1,559 | 24 octets for each of 64 places, whether the partition has them or not |
//! | 1,560 to 4,063 | Zeros |
//! | 4,064 to 4,095 | SHA3-256 of the 4,064 octets before |
//!
//! The 24 octets of a place are zeros, or say since when a trusted clock knows
//! of a copy of the storage server that lies there:
//!
//! | Octets | What |
//! |---|---|
//! | 0 to 15 | The first half of the hash that the copy's page had in the region: its SHA3-256, with zeros for the number in the disk's order. Never zeros |
//! | 16 to 23 | The date, in seconds since 1970, with a sign |
//!
//! A page that differs from all this in anything counts as no head, and so does
//! one of another format. Of two heads the second page's counts if its number is
//! ahead of the first's by 1 to 2^63 - 1, and else the first page's. **But no
//! number of days is known unless both pages have the same one.** A page that
//! was left behind may have one that was replaced since.
//!
//! ## How long a copy is kept
//!
//! - **For as many days as the head says,** by a trusted clock and the time in
//!   the copy's own head. Without a number, or without a time in the past,
//!   nothing goes for its age.
//! - **A copy of the storage server goes after 30 days at the most,** whatever
//!   the head says and also if it says nothing. Such a copy opens the whole
//!   disk for good, with the passphrase of its time (ADR 0098, rule 11). If it
//!   has no time of its own, or one from the future, it counts from the day on
//!   which a trusted clock first saw it.
//!
//! More days bring no more room, so a new copy may take an old one's place at
//! any time.
//!
//! # Secrets
//!
//! The copier holds a server's memory in plain form for a time. [`copy()`]
//! overwrites everything that it did so in before it returns, whether it made a
//! copy or not: its buffers ([`Room`]), the random octets, the keys, and
//! [`STACK`] octets of the stack, where the core file's writer leaves a page
//! and the cipher its key. `crates/rt/tests/crash_stack.rs` searches the stack.
//! What it writes is encrypted.
//!
//! **What isn't cleared:** registers, and what the caller's own [`Snapshot`]
//! keeps, such as its message buffer and its table of the threads.
//!
//! # Input from outside
//!
//! Whoever writes the disk chooses every octet of it, and a crashed server
//! those of its memory. So everything that reads is bounded, and the crate
//! refuses to be built with an index, an unchecked sum or an `unwrap`.
//!
//! [`Snapshot`]: aspis_core_dump::Snapshot

#![no_std]
#![forbid(unsafe_code)]
#![deny(
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::unreachable
)]
#![cfg_attr(
    test,
    allow(
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects,
        clippy::panic,
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::unreachable
    )
)]

// The unit tests run on the host, with std.
#[cfg(test)]
#[macro_use]
extern crate std;

mod copy;
pub mod derive;
pub mod eschatology;
mod medium;
mod open;
pub mod page;
pub mod places;
mod sink;

pub use aspis_interfaces::aspis::crash::record::v1::types;
#[doc(hidden)]
pub use copy::copy_wiping;
pub use copy::{About, Copied, CopyError, Recipients, Room, STACK, copy};
pub use derive::Spare;
pub use eschatology::Eschatology;
pub use medium::{Failed, Medium, Place};
pub use open::{OpenError, open};

/// A page, in octets.
pub const PAGE: usize = aspis_core_dump::PAGE;
/// A piece of the core file, in octets.
pub const PIECE: usize = 64 << 10;
/// A tag's octets.
pub const TAG: usize = aspis_crypto::aead::TAG_LEN;
/// A piece with its tag.
pub const SEALED: usize = PIECE + TAG;
/// The most pieces of a copy.
pub const PIECES: usize = 127;
/// The longest core file.
pub const CORE_LIMIT: u64 = (PIECES * PIECE) as u64;
/// Where the body begins in a place.
pub const BODY_AT: u64 = PAGE as u64;
/// The octets of a place.
pub const PLACE_LEN: u64 = 8 << 20;
/// The most places that a partition has.
pub const PLACES: usize = 64;
/// The server whose copy opens a whole disk, by its name in the boot manifest.
pub const OPENS_A_DISK: &str = "storage";
/// The highest sequence number.
pub const MAX_SEQUENCE: u64 = (1 << 63) - 1;
/// The most runs of resident pages that a core file keeps.
pub const RUNS: usize = 1024;
/// The copy's key when it is encrypted.
const WRAPPED: usize = types_consts::WRAPPED_LEN as usize;

use aspis_interfaces::aspis::crash::record::v1::consts as types_consts;

// The longest copy fits its place, and its last page too.
const _: () = {
    let end = PAGE + PIECES * SEALED;
    assert!(end == 8_329_200 && end.next_multiple_of(PAGE) as u64 <= PLACE_LEN);
    assert!(WRAPPED == aspis_crypto::aead::KEY_LEN + TAG);
    assert!(types_consts::CIPHERTEXT_LEN as usize == aspis_crypto::xwing::CIPHERTEXT_LEN);
};

/// A server's name: 1 to 32 octets.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Name {
    length: u8,
    octets: [u8; types_consts::MAX_NAME as usize],
}

impl Name {
    /// The name, or None if it is empty, too long, or has a character that no
    /// text of an interface may have.
    pub fn new(name: &str) -> Option<Self> {
        if name.is_empty() || !idl_rt::wire::is_text(name) {
            return None;
        }
        let mut octets = [0; types_consts::MAX_NAME as usize];
        octets
            .get_mut(..name.len())?
            .copy_from_slice(name.as_bytes());
        Some(Self {
            length: u8::try_from(name.len()).ok()?,
            octets,
        })
    }

    /// The name.
    pub fn as_str(&self) -> &str {
        self.octets
            .get(..usize::from(self.length))
            .and_then(|octets| core::str::from_utf8(octets).ok())
            .unwrap_or_default()
    }

    fn length(&self) -> u8 {
        self.length
    }

    fn padded(&self) -> &[u8] {
        &self.octets
    }
}

impl core::fmt::Debug for Name {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        core::fmt::Debug::fmt(self.as_str(), f)
    }
}
