// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The file in which a realm's root key is saved (C35): its private half,
//! encrypted under a [`RecoveryKey`] that is shown once. **No node stores
//! the root key,** so whoever founded the realm keeps both, apart from each
//! other.
//!
//! It is the third record of `aspis.keys.record/1`, and is written and read
//! as a [row](crate::row) is. It must be readable for as long as a root
//! lasts, 20 years: version 1 is never dropped.
//!
//! What the service does with the key is in [`crate::service`].

use alloc::{vec, vec::Vec};
use core::num::NonZeroU32;

use aspis_crypto::aead;
use aspis_interfaces::aspis::keys::record::v1::{consts, types};
use aspis_object_id::{Class, ObjectId};
use idl_rt::{
    view::{Bytes, Unknown as Later},
    wire::{EncodeCx, Reader, Writer},
};

use crate::{
    FORMAT,
    octets::{ALGORITHM, Unknown, array, array_into, decode, measure},
    secret::{PrivateKey, Record, RecoveryKey},
};

/// The longest file, in octets: what `sealed` can return.
pub const MAX_FILE: usize = 3072;

const WRAPPED: usize = consts::WRAPPED_KEY_LEN as usize;
const PROTECTION: types::Protection = types::Protection::RECOVERY_KEY;

/// Why a file can't be used.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum FileError {
    /// A later version may have written it.
    Unknown(Unknown),
    /// It isn't a file, the recovery key isn't its own, or something in it
    /// was changed. It doesn't say which.
    Damaged,
}

/// Which root key it is.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct AboutRoot {
    /// The realm, an ID of class `realm`.
    pub realm: ObjectId,
    /// Which of the realm's roots: 1 for the first.
    pub generation: NonZeroU32,
}

impl AboutRoot {
    pub(crate) fn is_sound(&self) -> bool {
        let id = &self.realm;
        id.version() == ObjectId::VERSION_1
            && id.class() == Class::REALM
            && id.authority().is_v8()
            && !id.is_well_known()
    }
}

/// A saved root key, still encrypted.
#[derive(Clone, PartialEq)]
pub struct RootFile {
    about: AboutRoot,
    public_key: Vec<u8>,
    nonce: [u8; aead::NONCE_LEN],
    wrapped: Vec<u8>,
}

impl RootFile {
    /// Encrypts a root key, whose two halves must be a pair. The recovery key
    /// and `nonce` are fresh from the entropy service for each file. None if
    /// `nonce` is zeros, or something else is out of its bounds.
    pub fn seal(
        about: AboutRoot,
        private_key: &PrivateKey,
        public_key: &[u8],
        recovery: &RecoveryKey,
        nonce: &[u8; aead::NONCE_LEN],
    ) -> Option<Self> {
        let mut file = Self {
            about,
            public_key: public_key.to_vec(),
            nonce: *nonce,
            wrapped: vec![0; WRAPPED],
        };
        if !file.is_sound() {
            return None;
        }
        let data = file.encode(&[])?;
        recovery
            .cipher()
            .seal(
                nonce,
                data.octets(),
                private_key.octets(),
                &mut file.wrapped,
            )
            .ok()?;
        Some(file)
    }

    /// Reads a file. What a later version may have written is told apart from
    /// damage: its version comes first, then the algorithm, then the
    /// protection. Then come the rest of its form, its generation, and the
    /// realm's class.
    pub fn read(octets: &[u8]) -> Result<Self, FileError> {
        if let Some(what) = Self::unknown(octets) {
            return Err(FileError::Unknown(what));
        }
        Self::decode(octets).ok_or(FileError::Damaged)
    }

    /// Decrypts the private key's octets. **Whether they and the public key
    /// are one pair isn't checked yet.** Whoever has no key to compare them
    /// with finds out by opening it.
    pub fn open(&self, recovery: &RecoveryKey) -> Result<PrivateKey, FileError> {
        let data = self.encode(&[]).ok_or(FileError::Damaged)?;
        let mut private = PrivateKey::zeros();
        recovery
            .cipher()
            .open(
                &self.nonce,
                data.octets(),
                &self.wrapped,
                private.octets_mut(),
            )
            .map_err(|_| FileError::Damaged)?;
        Ok(private)
    }

    /// Which root key it says it is. Only a file that opens shows that it is
    /// true.
    pub const fn about(&self) -> &AboutRoot {
        &self.about
    }

    /// The public key's octets.
    pub fn public_key(&self) -> &[u8] {
        &self.public_key
    }

    /// The file.
    pub fn octets(&self) -> Option<Record> {
        self.encode(&self.wrapped)
            .filter(|file| file.octets().len() <= MAX_FILE)
    }

    fn is_sound(&self) -> bool {
        self.about.is_sound()
            && self.nonce != [0; aead::NONCE_LEN]
            && self.public_key.len() == consts::PUBLIC_KEY_LEN as usize
            && self.wrapped.len() == WRAPPED
    }

    fn encode(&self, wrapped: &[u8]) -> Option<Record> {
        let file = types::RootFile {
            format: FORMAT,
            algorithm: ALGORITHM,
            protection: PROTECTION,
            generation: self.about.generation.get(),
            realm: self.about.realm.octets(),
            public_key: Bytes::Borrowed(&self.public_key),
            nonce: array(&self.nonce),
            wrapped: Bytes::Borrowed(wrapped),
            unknown_: Later::default(),
        };
        let mut out = Record::zeros(measure(|w| file.encode(w, &EncodeCx::ANY))?);
        file.encode(&mut Writer::new(out.octets_mut()), &EncodeCx::ANY)
            .ok()?;
        Some(out)
    }

    /// What this version doesn't know in the file's first octets, which stay
    /// in their places up to the version.
    fn unknown(octets: &[u8]) -> Option<Unknown> {
        let mut r = Reader::new(octets);
        let (format, algorithm) = (r.u16().ok()?, r.u16().ok()?);
        let protection = r.u8().ok()?;
        if format != FORMAT {
            Some(Unknown::Format(format))
        } else if algorithm != ALGORITHM.0 {
            Some(Unknown::Algorithm(algorithm))
        } else if protection != PROTECTION.0 {
            Some(Unknown::Protection(protection))
        } else {
            None
        }
    }

    fn decode(octets: &[u8]) -> Option<Self> {
        let file = decode(octets, types::RootFile::decode)?;
        let mut nonce = [0; aead::NONCE_LEN];
        array_into(&file.nonce, &mut nonce);
        let file = Self {
            about: AboutRoot {
                realm: ObjectId::from_octets(file.realm),
                generation: NonZeroU32::new(file.generation)?,
            },
            public_key: file.public_key.to_vec(),
            nonce,
            wrapped: file.wrapped.to_vec(),
        };
        file.is_sound().then_some(file)
    }
}

/// It leaves out the encrypted key.
impl core::fmt::Debug for RootFile {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("RootFile")
            .field("about", &self.about)
            .finish_non_exhaustive()
    }
}
