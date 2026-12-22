// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A row of the key table: one key, its private half encrypted under the
//! row's own wrapping key, which is in the [slot](crate::slot) (ADR 0086,
//! rules 3 to 5).

use alloc::{boxed::Box, vec, vec::Vec};
use core::num::NonZeroU32;

use aspis_crypto::{aead, composite::CompositeSigningKey};
pub use aspis_interfaces::aspis::keys::record::v1::types::Date;
use aspis_interfaces::aspis::keys::record::v1::{consts, types};
use aspis_object_id::{Class, ObjectId};
use idl_rt::{
    view::{Bytes, Unknown as Later},
    wire::{EncodeCx, Writer},
};

use crate::{
    FORMAT, Purpose,
    octets::{ALGORITHM, Head, Unknown, array, array_into, decode, measure},
    secret::{PrivateKey, WrappingKey},
};

/// A page of the key table, which holds one row.
pub const PAGE: usize = 4096;
/// The octets of the length before a row.
const LENGTH: usize = 4;

const WRAPPED: usize = consts::WRAPPED_KEY_LEN as usize;

/// Why a row can't be used. Neither is ever written over by itself.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RowError {
    /// A later version may have written it.
    Unknown(Unknown),
    /// It isn't a row, its tag doesn't verify under the row's wrapping key,
    /// or its private and public keys aren't one pair. It doesn't say which.
    Damaged,
}

/// What a row says of its key.
#[derive(Clone, PartialEq, Debug)]
pub struct About {
    /// The key's ID: a minted one of class `key`.
    pub key: ObjectId,
    /// What it is for.
    pub purpose: Purpose,
    /// The slot's incarnation when the row was written.
    pub incarnation: NonZeroU32,
    /// When the key was made, if the node knew.
    pub created: Option<Date>,
}

impl About {
    fn is_sound(&self) -> bool {
        let id = &self.key;
        id.version() == ObjectId::VERSION_1
            && id.class() == Class::KEY
            && id.authority().is_v8()
            && !id.is_well_known()
            && self
                .created
                .as_ref()
                .is_none_or(|d| d.nanos < 1_000_000_000)
    }
}

/// One key as the table holds it, still encrypted.
#[derive(Clone, PartialEq)]
pub struct Row {
    about: About,
    public_key: Vec<u8>,
    nonce: [u8; aead::NONCE_LEN],
    wrapped: Vec<u8>,
}

/// What a page of the table is.
#[derive(Clone, PartialEq, Debug)]
pub enum Page {
    /// All zeros.
    Empty,
    /// The slot has no wrapping key for the row, so its key is gone,
    /// whatever is left of it. The page may be cleared.
    Destroyed,
    /// A key. Whether it opens isn't known yet.
    Key(Row),
}

impl Page {
    /// Reads a page. `has_wrapping_key` is whether the slot has a wrapping
    /// key for this row.
    ///
    /// A version that this crate doesn't know comes first: a later version
    /// may keep its wrapping keys elsewhere.
    pub fn read(page: &[u8], has_wrapping_key: bool) -> Result<Page, RowError> {
        if page.len() != PAGE {
            return Err(RowError::Damaged);
        }
        if page.iter().all(|b| *b == 0) {
            return Ok(Page::Empty);
        }
        let row = Self::row(page);
        let unknown = match row {
            Some(octets) => Row::unknown(octets),
            None => None,
        };
        match (unknown, has_wrapping_key, row) {
            (Some(what), ..) => Err(RowError::Unknown(what)),
            (None, false, _) => Ok(Page::Destroyed),
            (None, true, None) => Err(RowError::Damaged),
            (None, true, Some(octets)) => {
                Row::decode(octets).map(Page::Key).ok_or(RowError::Damaged)
            }
        }
    }

    /// The row's octets, if the page holds a length, as many octets, and
    /// zeros.
    fn row(page: &[u8]) -> Option<&[u8]> {
        let (length, rest) = page.split_first_chunk::<LENGTH>()?;
        let length = usize::try_from(u32::from_be_bytes(*length)).ok()?;
        let (row, padding) = rest.split_at_checked(length)?;
        padding.iter().all(|b| *b == 0).then_some(row)
    }
}

impl Row {
    /// Encrypts `key` under the row's wrapping key. `nonce` is fresh from the
    /// entropy service for each write, and never zeros. None if `nonce` or
    /// something in `about` is out of its bounds.
    pub fn seal(
        about: About,
        key: &CompositeSigningKey,
        wrapping_key: &WrappingKey,
        nonce: &[u8; aead::NONCE_LEN],
    ) -> Option<Self> {
        let public_key = key.verifying_key().to_bytes();
        Self::seal_octets(
            about,
            &PrivateKey::of(key),
            &public_key,
            wrapping_key,
            nonce,
        )
    }

    /// The same, from the octets of the key's two halves, which must be a
    /// pair.
    pub(crate) fn seal_octets(
        about: About,
        private_key: &PrivateKey,
        public_key: &[u8],
        wrapping_key: &WrappingKey,
        nonce: &[u8; aead::NONCE_LEN],
    ) -> Option<Self> {
        if !about.is_sound() || *nonce == [0; aead::NONCE_LEN] {
            return None;
        }
        let mut row = Self {
            about,
            public_key: public_key.to_vec(),
            nonce: *nonce,
            wrapped: vec![0; WRAPPED],
        };
        let data = row.associated_data()?;
        wrapping_key
            .cipher()
            .seal(nonce, &data, private_key.octets(), &mut row.wrapped)
            .ok()?;
        Some(row)
    }

    /// Decrypts the key, and checks it against the public key beside it. The
    /// order is the tag, then the pair.
    pub fn open(&self, wrapping_key: &WrappingKey) -> Result<Box<CompositeSigningKey>, RowError> {
        self.private_key(wrapping_key)?
            .open(&self.public_key)
            .ok_or(RowError::Damaged)
    }

    /// Decrypts the private key's octets, whose pair isn't checked yet.
    pub(crate) fn private_key(&self, wrapping_key: &WrappingKey) -> Result<PrivateKey, RowError> {
        let data = self.associated_data().ok_or(RowError::Damaged)?;
        let mut private = PrivateKey::zeros();
        wrapping_key
            .cipher()
            .open(&self.nonce, &data, &self.wrapped, private.octets_mut())
            .map_err(|_| RowError::Damaged)?;
        Ok(private)
    }

    /// What the row says of its key. Only a key that opens shows that it is
    /// true.
    pub const fn about(&self) -> &About {
        &self.about
    }

    /// The public key's octets.
    pub fn public_key(&self) -> &[u8] {
        &self.public_key
    }

    /// The page that holds the row.
    pub fn page(&self) -> Option<Box<[u8; PAGE]>> {
        let octets = self.encode(&self.wrapped)?;
        let mut page = Box::new([0; PAGE]);
        let (length, rest) = page.split_first_chunk_mut::<LENGTH>()?;
        *length = u32::try_from(octets.len()).ok()?.to_be_bytes();
        rest.get_mut(..octets.len())?.copy_from_slice(&octets);
        Some(page)
    }

    /// Every field but the encrypted key: the row's octets with none there.
    fn associated_data(&self) -> Option<Vec<u8>> {
        self.encode(&[])
    }

    fn encode(&self, wrapped: &[u8]) -> Option<Vec<u8>> {
        let row = types::Row {
            format: FORMAT,
            state: types::RowState::LIVE,
            algorithm: ALGORITHM,
            purpose: self.about.purpose.number(),
            incarnation: self.about.incarnation.get(),
            key: self.about.key.octets(),
            public_key: Bytes::Borrowed(&self.public_key),
            nonce: array(&self.nonce),
            wrapped: Bytes::Borrowed(wrapped),
            created: self.about.created.clone(),
            unknown_: Later::default(),
        };
        let mut out = vec![0; measure(|w| row.encode(w, &EncodeCx::ANY))?];
        row.encode(&mut Writer::new(&mut out), &EncodeCx::ANY)
            .ok()?;
        Some(out)
    }

    /// What this version doesn't know in a row's octets, in the order of the
    /// checks.
    fn unknown(octets: &[u8]) -> Option<Unknown> {
        let head = Head::read(octets)?;
        if head.format != FORMAT {
            return Some(Unknown::Format(head.format));
        }
        if head.octet != types::RowState::LIVE.0 {
            return Some(Unknown::State(head.octet));
        }
        if head.algorithm != ALGORITHM.0 {
            return Some(Unknown::Algorithm(head.algorithm));
        }
        let row = decode(octets, types::Row::decode)?;
        match Purpose::from_number(row.purpose) {
            Some(_) => None,
            None => Some(Unknown::Purpose(row.purpose.0)),
        }
    }

    /// Reads a row whose head is this version's.
    fn decode(octets: &[u8]) -> Option<Self> {
        let row = decode(octets, types::Row::decode)?;
        let mut nonce = [0; aead::NONCE_LEN];
        array_into(&row.nonce, &mut nonce);
        let about = About {
            key: ObjectId::from_octets(row.key),
            purpose: Purpose::from_number(row.purpose)?,
            incarnation: NonZeroU32::new(row.incarnation)?,
            created: row.created,
        };
        let sound = about.is_sound()
            && nonce != [0; aead::NONCE_LEN]
            && row.public_key.len() == consts::PUBLIC_KEY_LEN as usize
            && row.wrapped.len() == WRAPPED;
        sound.then(|| Self {
            about,
            public_key: row.public_key.to_vec(),
            nonce,
            wrapped: row.wrapped.to_vec(),
        })
    }
}

/// It leaves out the encrypted key.
impl core::fmt::Debug for Row {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Row")
            .field("about", &self.about)
            .finish_non_exhaustive()
    }
}
