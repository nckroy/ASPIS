// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What a new operational key says of its own request for a certificate: which
//! node's CA it is for (`asking` of `aspis.ca/1`; ADR 0095, rule 2).
//!
//! The key service alone writes and signs it. The CA writes the same octets
//! with its own node's authority, and checks the signature under [`CONTEXT`].
//! So a request that another node was sent, whatever that one said it was, is
//! no request here.

use alloc::{boxed::Box, vec::Vec};

use aspis_crypto::hash;
use aspis_interfaces::aspis::ca::v1::types;
use aspis_object_id::Uuid;
use idl_rt::wire::{EncodeCx, Writer};

use crate::{
    octets::{array, measure},
    scheme::Signature,
};

/// The context of the signature under it. No other signature of an operational
/// key has it.
pub const CONTEXT: &[u8] = b"aspis.asking/1";

/// Its version.
const FORMAT: u16 = 1;

/// What the new key says.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Asking {
    /// The authority of the node whose CA is asked.
    pub ca: Uuid,
    /// The authority of the node that asks.
    pub node: Uuid,
    /// The SHA3-256 of the new key's octets.
    pub key: [u8; 32],
}

impl Asking {
    /// What the new key with these octets says.
    pub fn new(ca: Uuid, node: Uuid, key: &[u8]) -> Self {
        Self {
            ca,
            node,
            key: hash::sha3_256(key),
        }
    }

    /// The octets that are signed. None never happens: each part has its
    /// length.
    pub fn encode(&self) -> Option<Vec<u8>> {
        let record = types::Asking {
            format: FORMAT,
            ca: self.ca.octets(),
            node: self.node.octets(),
            key: array(&self.key),
        };
        let mut out = alloc::vec![0; measure(|w| record.encode(w, &EncodeCx::ANY))?];
        record
            .encode(&mut Writer::new(&mut out), &EncodeCx::ANY)
            .ok()?;
        Some(out)
    }
}

/// What one of the node's keys signs to get its certificate.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Asked {
    /// The signing request, in DER.
    pub request: Vec<u8>,
    /// The key's signature under an [`Asking`], with [`CONTEXT`]. On the heap,
    /// since a key is opened further up on the same stack.
    pub asking: Box<Signature>,
}
