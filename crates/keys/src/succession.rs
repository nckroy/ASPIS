// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The statement by which a node's earlier operational key names its new one
//! (`statement` of `aspis.ca/1`; ADR 0087, rule 7).
//!
//! The key service alone writes and signs it. Whoever issues certificates
//! reads it, and checks the signature under [`CONTEXT`]. No other signature
//! of an operational key has that context: those of TLS have the empty one.

use alloc::vec::Vec;

use aspis_crypto::hash;
use aspis_interfaces::aspis::ca::v1::{MINOR, consts, types};
use aspis_object_id::Uuid;
use aspis_x509::RealmDomain;
use idl_rt::{
    view::Str,
    wire::{DecodeCx, EncodeCx, Mode, Writer, decode_all},
};

use crate::octets::{array, array_into, measure};

/// The context of the signature under a statement.
pub const CONTEXT: &[u8] = b"aspis.succession/1";

/// The longest statement, in octets.
pub const MAX_STATEMENT: usize = consts::MAX_STATEMENT as usize;

/// The statement's version.
const FORMAT: u16 = 1;

/// What the earlier key says.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Succession {
    /// The realm that the node belongs to.
    pub realm: RealmDomain,
    /// The authority of the node whose key signs.
    pub earlier: Uuid,
    /// The authority of the node that has the new key: the same one, unless
    /// the node has taken a new identity.
    pub present: Uuid,
    /// The SHA3-256 of the new key's octets.
    pub key: [u8; 32],
}

impl Succession {
    /// The statement about the new key with these octets.
    pub fn new(realm: RealmDomain, earlier: Uuid, present: Uuid, key: &[u8]) -> Self {
        Self {
            realm,
            earlier,
            present,
            key: hash::sha3_256(key),
        }
    }

    /// The octets that are signed. None never happens: each part has its
    /// bounds.
    pub fn encode(&self) -> Option<Vec<u8>> {
        let record = types::Statement {
            format: FORMAT,
            realm: Str::Borrowed(self.realm.as_str()),
            earlier: self.earlier.octets(),
            present: self.present.octets(),
            key: array(&self.key),
        };
        let mut out = alloc::vec![0; measure(|w| record.encode(w, &EncodeCx::ANY))?];
        record
            .encode(&mut Writer::new(&mut out), &EncodeCx::ANY)
            .ok()?;
        Some(out)
    }

    /// Reads a statement. None if it isn't one of this version, or a part of
    /// it is out of its bounds: the realm isn't a domain name, or an authority
    /// is one that no key gives.
    pub fn decode(octets: &[u8]) -> Option<Self> {
        let mut cx = DecodeCx::new(MINOR, Mode::Strict, 0);
        let read = decode_all(octets, &mut cx, types::Statement::decode).ok()?;
        let mut key = [0; 32];
        array_into(&read.key, &mut key);
        let statement = Self {
            realm: RealmDomain::parse(&read.realm).ok()?,
            earlier: Uuid::from_octets(read.earlier),
            present: Uuid::from_octets(read.present),
            key,
        };
        let sound = read.format == FORMAT && statement.earlier.is_v8() && statement.present.is_v8();
        sound.then_some(statement)
    }
}

/// A statement, with what checks it.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct EarlierKey {
    /// The octets of a [`Succession`].
    pub statement: Vec<u8>,
    /// The earlier key's.
    pub public_key: Vec<u8>,
    /// By the earlier key, under [`CONTEXT`].
    pub signature: Vec<u8>,
}
