// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The seal of the genesis slot: the key service's own record, encrypted
//! under a key that only the passphrase gives. The crate's documentation has
//! the exact format, what the seal is bound to, and what the caller must hand
//! in as the open part.
//!
//! # No nonce can be used twice
//!
//! [`seal`] takes no nonce, no `iv` and no random number. It makes `iv` from
//! the slot key, the open part and the contents, and the body key from the
//! slot key and `iv`. So another record has another body key, and the nonce
//! of zeros is used once under each. Nothing here gives out a body key, or
//! seals under an `iv` that somebody hands in. The same record sealed twice
//! gives the same octets. The crate's documentation lists all that somebody
//! with only the disk sees.
//!
//! # An older slot opens too
//!
//! [`open`] takes every record that was ever sealed under this slot key. That
//! it succeeds doesn't show that the slot is the newest one.
//!
//! # Nothing here allocates
//!
//! The octets are the caller's, and so are the places for the results. The
//! key is borrowed, as the disk's are, and has a type of its own:
//!
//! ```
//! use aspis_seal::slot::{self, SlotKey};
//! fn seal(key: SlotKey, body: &mut [u8]) {
//!     let _ = slot::seal(key, b"open", b"contents", body);
//! }
//! ```
//!
//! It gives its octets to nobody but [`SlotKey::copy_to`]'s caller, for the
//! one copy that the key service keeps.
//!
//! # The page
//!
//! The boot stub hands the slot key on in a page of its own ([`SlotPage`]),
//! which the key service only reads. Numbers are little-endian, and the first
//! 16 octets are laid out as those of the storage server's
//! [`page`].
//!
//! | Octets | Field |
//! |---|---|
//! | 0–7 | `ASPISKEY` |
//! | 8–9 | version, 1 |
//! | 10 | flags: 1, the present key is there; 2, the next key is there |
//! | 11–15 | zeros |
//! | 16–47 | the present slot key |
//! | 48–79 | the next slot key |
//!
//! The next key is there only while the passphrase is being changed: the slot
//! is opened with the present one, and written under the next.

use aspis_crypto::aead::{ChaCha20Poly1305Key, NONCE_LEN, TAG_LEN};
use aspis_crypto::hash::Sha3_256;
use zeroize::Zeroize;

use crate::Error;
use crate::page::{self, After, HEAD_LEN, Kind, NEXT, PRESENT, has, put, set_flag};
use crate::shared::{KEY_LEN, is_zeros, label, sha3, unseen, wiped};

/// The length of `iv` in octets.
pub const IV_LEN: usize = Sha3_256::LEN;
/// The most octets that a sealed body has, its tag included.
pub const MOST_BODY: usize = 6600;
/// How many octets a body has more than its contents: the tag.
pub const OVERHEAD: usize = TAG_LEN;

/// Each body key encrypts once.
const NONCE: [u8; NONCE_LEN] = [0; NONCE_LEN];

/// The key that a slot is sealed under, where it lies. It lasts from one
/// change of the passphrase to the next.
///
/// It is only a reference, so it clears nothing. Whoever has the octets does
/// that.
#[derive(Clone, Copy)]
pub struct SlotKey<'a>(&'a [u8; KEY_LEN]);

impl<'a> SlotKey<'a> {
    /// The key that these octets are. [`Error::Zero`] for zeros, as they are
    /// in memory that nobody put a key in.
    pub fn new(octets: &'a [u8; KEY_LEN]) -> Result<Self, Error> {
        if is_zeros(octets) {
            return Err(Error::Zero);
        }
        Ok(Self(octets))
    }

    /// Copies its octets into `place`, which the caller clears.
    pub fn copy_to(&self, place: &mut [u8; KEY_LEN]) {
        place.copy_from_slice(self.0);
    }

    /// The key that was derived.
    #[cfg(feature = "passphrase")]
    pub(crate) fn of(octets: &'a [u8; KEY_LEN]) -> Self {
        Self(octets)
    }

    fn octets(&self) -> &'a [u8; KEY_LEN] {
        self.0
    }

    /// The cipher of the one record that has this `iv`. Only for use inside
    /// [`wiped`].
    fn cipher(self, iv: &[u8; IV_LEN]) -> ChaCha20Poly1305Key {
        ChaCha20Poly1305Key::from_bytes(&sha3(&[label::SLOT_BODY_KEY, self.0, iv]))
    }
}

unseen!(SlotKey<'_>);

/// The associated data of a body, whose open part has this hash.
fn bound(open_part: &[u8; Sha3_256::LEN]) -> [u8; label::SLOT.len() + Sha3_256::LEN] {
    let mut out = [0; label::SLOT.len() + Sha3_256::LEN];
    let (name, hash) = out.split_at_mut(label::SLOT.len());
    name.copy_from_slice(label::SLOT);
    hash.copy_from_slice(open_part);
    out
}

/// Seals `contents` into `body`, and gives the `iv` that belongs beside it.
/// `open_part` is the encoded record with `iv` as zeros and `body` empty (the
/// crate's documentation says why).
///
/// [`Error::Length`] if `body` hasn't [`OVERHEAD`] octets more than
/// `contents`, or more than [`MOST_BODY`]. Then `body` is zeros.
pub fn seal(
    key: SlotKey<'_>,
    open_part: &[u8],
    contents: &[u8],
    body: &mut [u8],
) -> Result<[u8; IV_LEN], Error> {
    let sealed = seal_into(key, open_part, contents, body);
    if sealed.is_err() {
        body.zeroize();
    }
    sealed
}

fn seal_into(
    key: SlotKey<'_>,
    open_part: &[u8],
    contents: &[u8],
    body: &mut [u8],
) -> Result<[u8; IV_LEN], Error> {
    if body.len() > MOST_BODY || body.len().checked_sub(TAG_LEN) != Some(contents.len()) {
        return Err(Error::Length);
    }
    let hash = sha3(&[open_part]);
    wiped(|| {
        let iv = sha3(&[label::SLOT_IV, key.0, &hash, contents]);
        key.cipher(&iv)
            .seal(&NONCE, &bound(&hash), contents, body)?;
        Ok(iv)
    })
}

/// Opens `body` into `contents`, for the record with this `iv` and this open
/// part, which is as for [`seal`].
///
/// The lengths are looked at first: [`Error::Length`] if `body` is shorter
/// than a tag or longer than [`MOST_BODY`], or if `contents` hasn't
/// [`OVERHEAD`] octets less. Then the tag: [`Error::Refused`] for the wrong
/// key, and if anything was changed. After either `contents` is zeros.
///
/// `iv` isn't computed again. The body key is made from it, so the tag is
/// wrong for any other.
///
/// **It says nothing about age.** An older slot of the same lock opens as the
/// newest does.
pub fn open(
    key: SlotKey<'_>,
    iv: &[u8; IV_LEN],
    open_part: &[u8],
    body: &[u8],
    contents: &mut [u8],
) -> Result<(), Error> {
    let opened = open_into(key, iv, open_part, body, contents);
    if opened.is_err() {
        contents.zeroize();
    }
    opened
}

fn open_into(
    key: SlotKey<'_>,
    iv: &[u8; IV_LEN],
    open_part: &[u8],
    body: &[u8],
    contents: &mut [u8],
) -> Result<(), Error> {
    if body.len() > MOST_BODY || body.len().checked_sub(TAG_LEN) != Some(contents.len()) {
        return Err(Error::Length);
    }
    let bound = bound(&sha3(&[open_part]));
    wiped(|| key.cipher(iv).open(&NONCE, &bound, body, contents))?;
    Ok(())
}

/// The octets of the slot's page that are used.
pub const PAGE_LEN: usize = NEXT_AT + KEY_LEN;
const KEY_AT: usize = HEAD_LEN;
const NEXT_AT: usize = KEY_AT + KEY_LEN;

/// What the key service's page says: the slot keys, where they lie in it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SlotPage<'p> {
    /// The key of the slot that is stored. `None` in a page that the stub
    /// hadn't filled yet.
    pub present: Option<SlotKey<'p>>,
    /// The key that the next slot is written under, while the passphrase is
    /// being changed. It is never there without a present one.
    pub next: Option<SlotKey<'p>>,
}

impl<'p> SlotPage<'p> {
    /// Reads a page. [`Error::Format`] for anything else than a page of this
    /// kind, for a version or a flag that isn't known, and for a next key
    /// without a present one. [`Error::Zero`] if a key is zeros though its
    /// flag is set. A key whose flag isn't set isn't there, whatever lies in
    /// its place.
    pub fn read(page: &'p [u8; PAGE_LEN]) -> Result<Self, Error> {
        const FITS: &str = "the parts are the page";
        let (head, keys) = page.split_first_chunk().expect(FITS);
        let (present, next) = keys.split_first_chunk().expect(FITS);
        let next = next.first_chunk().expect(FITS);
        page::check(head, Kind::Slot)?;
        if has(head, NEXT) && !has(head, PRESENT) {
            return Err(Error::Format);
        }
        let key = |flag, octets| has(head, flag).then(|| SlotKey::new(octets)).transpose();
        Ok(Self {
            present: key(PRESENT, present)?,
            next: key(NEXT, next)?,
        })
    }

    /// Fills the page. Whatever was in it is cleared first, so it has a next
    /// key only if `next` is one. Each key is there before its flag says so,
    /// and an old one's flag goes before the key does.
    pub fn write(page: &mut [u8; PAGE_LEN], present: SlotKey<'_>, next: Option<SlotKey<'_>>) {
        Self::write_with(page, present, next, &mut |_, _| {});
    }

    fn write_with(
        page: &mut [u8; PAGE_LEN],
        present: SlotKey<'_>,
        next: Option<SlotKey<'_>>,
        after: After<'_>,
    ) {
        let (head, keys) = page.split_first_chunk_mut().expect("a page has a head");
        for flag in [NEXT, PRESENT] {
            set_flag(head, flag, false, after);
        }
        put(head, 0, 0, &[0; HEAD_LEN], after);
        put(keys, HEAD_LEN, 0, &[0; PAGE_LEN - HEAD_LEN], after);
        page::begin(head, Kind::Slot, after);
        put(keys, HEAD_LEN, KEY_AT - HEAD_LEN, present.0, after);
        set_flag(head, PRESENT, true, after);
        if let Some(next) = next {
            put(keys, HEAD_LEN, NEXT_AT - HEAD_LEN, next.0, after);
            set_flag(head, NEXT, true, after);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::page::states;

    /// Whatever octet is the last one that is written, the page is none, or
    /// each key that it has is whole. An old key is never there beside a new
    /// one.
    #[test]
    fn a_page_can_be_cut_off_at_any_write() {
        let keys = [[7; KEY_LEN], [8; KEY_LEN], [9; KEY_LEN], [10; KEY_LEN]];
        let [present, next, old, old_next] = keys.each_ref().map(|k| SlotKey::new(k).unwrap());
        let zeros = [0; PAGE_LEN];
        let mut used = zeros;
        SlotPage::write(&mut used, old, Some(old_next));
        for (start, has_next) in [(zeros, false), (zeros, true), (used, false), (used, true)] {
            let next = has_next.then_some(next);
            let states = states(start, |page, after| {
                SlotPage::write_with(page, present, next, after);
            });
            let writes = 2 + PAGE_LEN + 10 + 33 * (1 + usize::from(has_next));
            assert_eq!(states.len(), 1 + writes);
            let mut told: std::vec::Vec<_> = states
                .iter()
                .map(|page| match SlotPage::read(page) {
                    Ok(read) => Some((read.present, read.next)),
                    Err(e) => {
                        assert_eq!(e, Error::Format);
                        None
                    }
                })
                .collect();
            told.dedup();
            let mut want = std::vec::Vec::new();
            if start == used {
                want.push(Some((Some(old), Some(old_next))));
                want.push(Some((Some(old), None)));
                want.push(Some((None, None)));
            }
            want.extend([None, Some((None, None)), Some((Some(present), None))]);
            if has_next {
                want.push(Some((Some(present), next)));
            }
            assert_eq!(told, want);
        }
    }
}
