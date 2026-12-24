// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What a node shows to get a certificate (`request` of `aspis.ca/1`).

use alloc::vec::Vec;

use aspis_interfaces::aspis::ca::v1::{MINOR, types};
use idl_rt::{view::Seq, wire::EncodeCx};

use crate::{
    octets::{array, bytes, encode},
    outside::EarlierKey,
    stored::Address,
};

/// The parts of a request, as the key service gave them.
pub(crate) struct Request<'a> {
    pub genesis_key: &'a [u8],
    pub genesis_certificate: &'a [u8],
    pub signing_request: &'a [u8],
    /// The new key's signature that says which CA the request is for.
    pub asking: &'a [u8],
    pub boots: u64,
    pub counted: bool,
    pub addresses: &'a [Address],
    pub earlier: Option<&'a EarlierKey>,
}

impl Request<'_> {
    /// The octets, or None if the key service gave something that is out of
    /// its bounds.
    pub fn encode(&self) -> Option<Vec<u8>> {
        let ips: Vec<_> = self.addresses.iter().map(|a| a.ip.octets()).collect();
        let all = self.addresses.iter().zip(&ips);
        let addresses: Vec<_> = all
            .map(|(address, ip)| types::Address {
                ip: array(ip),
                port: address.port,
            })
            .collect();
        let request = types::Request {
            genesis_key: bytes(self.genesis_key),
            genesis_certificate: bytes(self.genesis_certificate),
            signing_request: bytes(self.signing_request),
            asking: bytes(self.asking),
            boots: self.boots,
            counted: self.counted,
            addresses: Seq::from(&addresses[..]),
            earlier: self.earlier.map(|earlier| types::EarlierKey {
                statement: bytes(&earlier.statement),
                public_key: bytes(&earlier.public_key),
                signature: bytes(&earlier.signature),
            }),
            unknown_: Default::default(),
        };
        let cx = EncodeCx {
            minor: MINOR,
            ..EncodeCx::ANY
        };
        encode(|w| request.encode(w, &cx))
    }
}
