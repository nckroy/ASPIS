// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the records share: their heads, and their encoding.

use aspis_crypto::{composite, xwing};
use aspis_interfaces::aspis::keys::record::v1::{MINOR, consts, types};
use idl_rt::{
    view::{Array, Elem, Seq},
    wire::{DecodeCx, DecodeError, EncodeError, Mode, Reader, Writer, decode_all},
};

/// The algorithm of every key so far.
pub(crate) const ALGORITHM: types::Algorithm = types::Algorithm::MLDSA65_RSA3072_PSS_SHA512;

// The format's lengths are the keys' own.
const _: () = {
    assert!(consts::PRIVATE_KEY_LEN as usize == composite::PRIVATE_KEY_LEN);
    assert!(consts::PUBLIC_KEY_LEN as usize == composite::PUBLIC_KEY_LEN);
    assert!(
        consts::WRAPPED_KEY_LEN as usize
            == composite::PRIVATE_KEY_LEN + aspis_crypto::aead::TAG_LEN
    );
    // A root key's file wraps two secrets under one tag.
    assert!(
        consts::WRAPPED_ROOT_LEN as usize
            == composite::PRIVATE_KEY_LEN + xwing::SECRET_KEY_LEN + aspis_crypto::aead::TAG_LEN
    );
    assert!(consts::EMERGENCY_KEY_LEN as usize == xwing::PUBLIC_KEY_LEN);
    assert!(consts::MAX_ROWS as usize == crate::ROWS);
    assert!(consts::MAX_REALM as usize == aspis_x509::RealmDomain::MAX_LEN);
};

/// Something in a record that this version doesn't know. The record may be
/// a later version's, so it is refused and never written over.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Unknown {
    /// The format's version.
    Format(u16),
    /// How the slot is sealed.
    Sealing(u8),
    /// A key's algorithm.
    Algorithm(u16),
    /// A row's state.
    State(u8),
    /// What a row's key is for.
    Purpose(u8),
    /// How a saved root key is protected.
    Protection(u8),
}

/// The first octets of a record, which every version has in the same place
/// up to the version.
pub(crate) struct Head {
    pub format: u16,
    /// The slot's sealing method, or a row's state.
    pub octet: u8,
    pub algorithm: u16,
}

impl Head {
    /// The head, if there are octets enough for one.
    pub(crate) fn read(octets: &[u8]) -> Option<Self> {
        let mut r = Reader::new(octets);
        Some(Self {
            format: r.u16().ok()?,
            octet: r.u8().ok()?,
            algorithm: r.u16().ok()?,
        })
    }
}

/// Decodes one whole record of version 1, which has no field that this crate
/// doesn't know.
pub(crate) fn decode<'a, T>(
    octets: &'a [u8],
    f: impl FnOnce(&mut Reader<'a>, &mut DecodeCx) -> Result<T, DecodeError>,
) -> Option<T> {
    decode_all(octets, &mut DecodeCx::new(MINOR, Mode::Strict, 0), f).ok()
}

/// How many octets `f` writes, or None if a value is out of its bounds.
pub(crate) fn measure(f: impl FnOnce(&mut Writer<'_>) -> Result<(), EncodeError>) -> Option<usize> {
    let mut w = Writer::measure();
    f(&mut w).ok()?;
    Some(w.len())
}

/// The octets of an array on the wire. The octets are written straight into
/// `out`, since they may be secret.
pub(crate) fn array_into<const N: u32>(from: &Array<'_, u8, N>, out: &mut [u8]) {
    for (to, b) in out.iter_mut().zip(from.iter()) {
        *to = b;
    }
}

/// An array to encode.
pub(crate) fn array<const N: u32>(octets: &[u8]) -> Array<'_, u8, N> {
    Array(Seq::Slice(octets))
}

/// Whether `items` is in strictly ascending order of `key`.
pub(crate) fn ascending<'a, T: Elem<'a> + Clone, K: PartialOrd>(
    items: &Seq<'a, T>,
    key: impl Fn(&T) -> K,
) -> bool {
    items
        .iter()
        .zip(items.iter().skip(1))
        .all(|(a, b)| key(&a) < key(&b))
}
