// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The head's page: 4,096 octets in front of a body.

use aspis_crypto::hash::{Sha3_256, sha3_256};
use aspis_interfaces::aspis::crash::record::v1::MINOR;
use idl_rt::view::{Array, Bytes, Seq};
use idl_rt::wire::{DecodeCx, EncodeCx, Mode, Writer, decode_all};

use crate::types::{CrashHead, KeyKind, Method, SealedKey};
use crate::{MAX_SEQUENCE, PAGE, PIECE, PIECES, TAG, WRAPPED};

/// The version of the format.
pub const FORMAT: u16 = 1;
/// The octets of the length before the head.
const LENGTH: usize = 4;
/// The octets that the page's hash covers.
const HASHED: usize = PAGE - 32;
/// Where the copy's number in the disk's order lies, in 8 octets.
const ORDER_AT: usize = HASHED - 8;
/// The most octets that a head may have: what is left of the page.
pub const MAX_HEAD: usize = ORDER_AT - LENGTH;

/// Why a page gives no head.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PageError {
    /// A later version wrote it.
    Format(u16),
    /// It is encrypted in a way that this version doesn't know.
    Method(u8),
    /// It isn't a head, or not a whole one.
    Damaged,
}

/// A head that can't be written: a field is out of its bounds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Unsound;

/// Reads a head's page. Zeros are an empty place: None.
///
/// The length and the hash come first, then the format, then the method, then
/// all the rest.
pub fn read(page: &[u8; PAGE]) -> Result<Option<CrashHead<'_>>, PageError> {
    Ok(read_with_digest(page)?.map(|(head, _)| head))
}

/// The same with the page's [`digest`]. The two hashes begin alike, so to work
/// them out together takes half the time.
pub(crate) fn read_with_digest(
    page: &[u8; PAGE],
) -> Result<Option<(CrashHead<'_>, [u8; 32])>, PageError> {
    if page.iter().all(|o| *o == 0) {
        return Ok(None);
    }
    let front = front_of(page);
    let octets = framed(page, front.clone()).ok_or(PageError::Damaged)?;
    let &[a, b, method, ..] = octets else {
        return Err(PageError::Damaged);
    };
    let format = u16::from_be_bytes([a, b]);
    if format != FORMAT {
        return Err(PageError::Format(format));
    }
    if method != Method::XWing.value() {
        return Err(PageError::Method(method));
    }
    let mut cx = DecodeCx::new(MINOR, Mode::Strict, 0);
    let head = decode_all(octets, &mut cx, CrashHead::decode).map_err(|_| PageError::Damaged)?;
    if is_sound(&head) {
        Ok(Some((head, unnumbered(front))))
    } else {
        Err(PageError::Damaged)
    }
}

/// The head's octets, if the page holds a length, as many octets, zeros, any
/// number in the disk's order, and the hash of all that. `hashed` is the hash
/// up to that number.
fn framed(page: &[u8; PAGE], mut hashed: Sha3_256) -> Option<&[u8]> {
    let (front, rest) = page.split_at_checked(ORDER_AT)?;
    let (order, hash) = rest.split_at_checked(HASHED.checked_sub(ORDER_AT)?)?;
    hashed.update(order);
    if hashed.finalize() != *hash {
        return None;
    }
    let (length, rest) = front.split_first_chunk::<LENGTH>()?;
    let length = usize::try_from(u32::from_be_bytes(*length)).ok()?;
    let (head, zeros) = rest.split_at_checked(length)?;
    zeros.iter().all(|o| *o == 0).then_some(head)
}

/// Writes a head's page, as it is in the region: without a number in the
/// disk's order.
pub fn write(head: &CrashHead<'_>, page: &mut [u8; PAGE]) -> Result<(), Unsound> {
    if !is_sound(head) {
        return Err(Unsound);
    }
    page.fill(0);
    let (hashed, hash) = page.split_at_mut_checked(HASHED).ok_or(Unsound)?;
    let (front, _) = hashed.split_at_mut_checked(ORDER_AT).ok_or(Unsound)?;
    let (length, rest) = front.split_first_chunk_mut::<LENGTH>().ok_or(Unsound)?;
    let n = encode(head, rest).ok_or(Unsound)?.len();
    *length = u32::try_from(n).map_err(|_| Unsound)?.to_be_bytes();
    hash.copy_from_slice(&sha3_256(hashed));
    Ok(())
}

/// The hash that the page had when the copy was made, whatever its number in
/// the disk's order is now. Two copies are the same one exactly when these
/// are.
pub fn digest(page: &[u8; PAGE]) -> [u8; 32] {
    unnumbered(front_of(page))
}

/// The hash of what comes before the number in the disk's order, unfinished.
fn front_of(page: &[u8; PAGE]) -> Sha3_256 {
    let mut hash = Sha3_256::new();
    hash.update(page.get(..ORDER_AT).unwrap_or_default());
    hash
}

/// The same, finished with the number 0.
fn unnumbered(mut front: Sha3_256) -> [u8; 32] {
    front.update(&[0; HASHED - ORDER_AT]);
    front.finalize()
}

/// The copy's number in the disk's order: 0 in the region.
pub fn order(page: &[u8; PAGE]) -> u64 {
    let octets = page.get(ORDER_AT..).and_then(<[u8]>::first_chunk);
    octets.copied().map_or(0, u64::from_be_bytes)
}

/// Gives a page its number in the disk's order, and makes its hash right.
pub fn set_order(page: &mut [u8; PAGE], order: u64) {
    if let Some((hashed, hash)) = page.split_at_mut_checked(HASHED) {
        if let Some(to) = hashed.last_chunk_mut() {
            *to = order.to_be_bytes();
        }
        hash.copy_from_slice(&sha3_256(hashed));
    }
}

/// What the tag of each `wrapped` covers: the head's octets with every
/// `wrapped` empty. They are written to the front of `out`.
pub fn associated_data<'o>(head: &CrashHead<'_>, out: &'o mut [u8]) -> Option<&'o [u8]> {
    let mut bare = [const { None }; 2];
    for (to, key) in bare.iter_mut().zip(head.keys.iter()) {
        *to = Some(SealedKey {
            wrapped: Bytes::Borrowed(&[]),
            ..key
        });
    }
    match bare {
        [Some(a), Some(b)] => bare_head(head, &[a, b], out),
        [Some(a), None] => bare_head(head, &[a], out),
        _ => None,
    }
}

fn bare_head<'o>(
    head: &CrashHead<'_>,
    keys: &[SealedKey<'_>],
    out: &'o mut [u8],
) -> Option<&'o [u8]> {
    let bare = CrashHead {
        keys: Seq::Slice(keys),
        ..head.clone()
    };
    encode(&bare, out)
}

fn encode<'o>(head: &CrashHead<'_>, out: &'o mut [u8]) -> Option<&'o [u8]> {
    let mut writer = Writer::new(out);
    head.encode(&mut writer, &EncodeCx::ANY).ok()?;
    let n = writer.len();
    out.get(..n)
}

/// What the types can't say of a head: the format, the bounds of the sequence
/// number and the time, that the lengths agree, and which keys there are.
fn is_sound(head: &CrashHead<'_>) -> bool {
    let core = usize::try_from(head.core_length).unwrap_or(usize::MAX);
    let pieces = usize::from(head.pieces);
    let mut last = 0;
    let keys = head.keys.iter().all(|key| {
        let rising = key.kind.value() > last;
        last = key.kind.value();
        rising && key.wrapped.len() == WRAPPED
    });
    head.format == FORMAT
        && (1..=MAX_SEQUENCE).contains(&head.sequence)
        && !head.server.is_empty()
        && head.time.as_ref().is_none_or(|t| t.nanos < 1_000_000_000)
        && (1..=PIECES).contains(&pieces)
        && core.div_ceil(PIECE) == pieces
        && usize::try_from(head.body_length).ok() == pieces.saturating_mul(TAG).checked_add(core)
        && keys
        && !head.keys.is_empty()
}

/// The octets of a field of fixed length.
pub(crate) fn array<const N: usize, const M: u32>(field: &Array<'_, u8, M>) -> [u8; N] {
    let mut out = [0; N];
    for (to, octet) in out.iter_mut().zip(field.iter()) {
        *to = octet;
    }
    out
}

/// The entry for the pair of `kind`, if the copy has one.
pub(crate) fn key_of<'a>(head: &CrashHead<'a>, kind: KeyKind) -> Option<SealedKey<'a>> {
    head.keys.iter().find(|key| key.kind == kind)
}
