// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Opens a copy with a secret key: for a tool on another computer.

use aspis_crypto::Zeroizing;
use aspis_crypto::aead::{ChaCha20Poly1305Key, KEY_LEN};
use aspis_crypto::xwing::{CIPHERTEXT_LEN, XWingCiphertext, XWingSecretKey};
use zeroize::Zeroize;

use crate::derive::{WRAP_NONCE, piece_nonce, wrap_key};
use crate::medium::{Failed, Medium, Place};
use crate::page::{self, PageError};
use crate::sink::place_of;
use crate::types::{CrashHead, KeyKind};
use crate::{PAGE, PIECE, SEALED, TAG};

/// Why a copy isn't opened.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpenError {
    /// The place is empty.
    Empty,
    /// The head can't be read.
    Head(PageError),
    /// The body isn't the one that the head is about: it was changed, or only
    /// a part of it was written.
    Body,
    /// The copy wasn't made for a key pair of this kind.
    NoSuchKey,
    /// The key is another one, or the head was changed. Nothing can tell
    /// which.
    Refused,
    /// This piece was changed, though the body has the hash in the head. Only
    /// whoever knew the copy's key can have made that.
    Piece(u16),
    /// The copy couldn't be read, or what came out of it not be taken.
    Medium,
}

impl From<Failed> for OpenError {
    fn from(_: Failed) -> Self {
        OpenError::Medium
    }
}

impl core::fmt::Display for OpenError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let says = match self {
            Self::Empty => "there is no copy in this place",
            Self::Head(PageError::Format(n)) => {
                return write!(f, "a later version made this copy, in format {n}");
            }
            Self::Head(PageError::Method(n)) => {
                return write!(f, "this copy is encrypted by method {n}, which isn't known");
            }
            Self::Head(PageError::Damaged) => "the copy's head is damaged",
            Self::Body => "the copy is damaged, or only a part of it was written",
            Self::NoSuchKey => "this copy wasn't made for a key of that kind",
            Self::Refused => "the key is wrong, or the copy's head was changed",
            Self::Piece(n) => return write!(f, "piece {n} of the copy was changed"),
            Self::Medium => "the copy couldn't be read",
        };
        f.write_str(says)
    }
}

/// Opens a copy, and gives the core file's octets to `take`, from front to
/// back.
///
/// `take` gets a piece only after its tag was checked, so it never sees an
/// octet that the copier didn't write. But it gets the first pieces before the
/// last ones are checked. **What it got is the core file only if this returns
/// `Ok`,** with the length.
///
/// `secret` is the secret key of the pair of `kind`: for the administrator's,
/// `aspis_seal::crash::secret_key` at the head's salt and cost. Whoever wrote
/// the disk chose the cost, so check it with `aspis_seal::SealCost::check`
/// before any memory is set aside for it.
///
/// `buffer` holds plain octets for a time and is zeros afterwards. The stack
/// isn't overwritten: this runs on a computer whose processes are apart.
pub fn open<M: Medium + ?Sized>(
    place: &mut Place<'_, M>,
    kind: KeyKind,
    secret: &XWingSecretKey,
    buffer: &mut [u8; SEALED],
    take: &mut dyn FnMut(&[u8]) -> Result<(), Failed>,
) -> Result<u32, OpenError> {
    let mut octets = [0; PAGE];
    place.read(0, &mut octets)?;
    let head = page::read(&octets)
        .map_err(OpenError::Head)?
        .ok_or(OpenError::Empty)?;
    let done = opened(place, &head, kind, secret, buffer, take);
    buffer.zeroize();
    done.map(|()| head.core_length)
}

fn opened<M: Medium + ?Sized>(
    place: &mut Place<'_, M>,
    head: &CrashHead<'_>,
    kind: KeyKind,
    secret: &XWingSecretKey,
    buffer: &mut [u8; SEALED],
    take: &mut dyn FnMut(&[u8]) -> Result<(), Failed>,
) -> Result<(), OpenError> {
    if place.body_hash(head.body_length, buffer)? != page::array(&head.body_hash) {
        return Err(OpenError::Body);
    }
    let cipher = ChaCha20Poly1305Key::from_bytes(&*copy_key(head, kind, secret, buffer)?);
    let mut left = usize::try_from(head.core_length).map_err(|_| OpenError::Body)?;
    for piece in 0..head.pieces {
        let length = left.min(PIECE);
        left = left.saturating_sub(length);
        let whole = length.saturating_add(TAG);
        let sealed = buffer.get_mut(..whole).ok_or(OpenError::Body)?;
        let at = place_of(usize::from(piece)).map_err(|_| OpenError::Body)?;
        place.read(at, sealed)?;
        let (text, tag) = sealed
            .split_last_chunk_mut::<TAG>()
            .ok_or(OpenError::Body)?;
        let last = piece.checked_add(1) == Some(head.pieces);
        cipher
            .open_in_place(&piece_nonce(piece, last), &[], text, tag)
            .map_err(|_| OpenError::Piece(piece))?;
        take(text)?;
    }
    Ok(())
}

/// The copy's key, by way of the pair of `kind`.
fn copy_key(
    head: &CrashHead<'_>,
    kind: KeyKind,
    secret: &XWingSecretKey,
    buffer: &mut [u8; SEALED],
) -> Result<Zeroizing<[u8; KEY_LEN]>, OpenError> {
    let entry = page::key_of(head, kind).ok_or(OpenError::NoSuchKey)?;
    let ciphertext: [u8; CIPHERTEXT_LEN] = page::array(&entry.ciphertext);
    let shared = XWingCiphertext::from_bytes(&ciphertext)
        .and_then(|ciphertext| secret.decapsulate(&ciphertext))
        .map_err(|_| OpenError::Refused)?;
    let data = page::associated_data(head, buffer).ok_or(OpenError::Refused)?;
    let mut key = Zeroizing::new([0; KEY_LEN]);
    ChaCha20Poly1305Key::from_bytes(&wrap_key(kind, shared.as_bytes()))
        .open(&WRAP_NONCE, data, &entry.wrapped, &mut key[..])
        .map_err(|_| OpenError::Refused)?;
    Ok(key)
}
