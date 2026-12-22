// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Certificate signing requests made of parts that a test replaces one at a
//! time.

use aspis_x509::{Certificate, Request};

use super::pki::{self, public};
use super::{ALGORITHM, extension, id_ce, tlv};

/// The committed request `name`.
pub fn golden(name: &str) -> Request {
    Request::decode(pki::golden(name)).unwrap()
}

/// 1.2.840.113549.1.9.14: `extensionRequest`.
pub const EXTENSION_REQUEST: [u8; 11] = [6, 9, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 9, 14];
/// 1.2.840.113549.1.9.7: `challengePassword`.
pub const CHALLENGE: [u8; 11] = [6, 9, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 9, 7];

/// A request's parts, each in DER.
#[derive(Clone)]
pub struct Parts {
    pub version: Vec<u8>,
    pub subject: Vec<u8>,
    pub key_algorithm: Vec<u8>,
    pub key: Vec<u8>,
    /// The whole last field.
    pub attributes: Vec<u8>,
    pub algorithm: Vec<u8>,
    pub signature: Vec<u8>,
}

impl Parts {
    /// The parts of a request the library wrote, with these attributes.
    pub fn of(request: &Request, key: &str, attributes: &[Vec<u8>]) -> Self {
        let der = request.as_der();
        Self {
            version: vec![2, 1, 0],
            subject: request.subject().as_der().to_vec(),
            key_algorithm: ALGORITHM.to_vec(),
            key: tlv(3, &[&[0], &public(key).to_bytes()]),
            attributes: tlv(0xa0, &[&attributes.concat()]),
            algorithm: ALGORITHM.to_vec(),
            signature: tlv(3, &[&[0], &der[der.len() - 3693..]]),
        }
    }

    pub fn build(&self) -> Vec<u8> {
        let key_info = tlv(0x30, &[&self.key_algorithm, &self.key]);
        let info = tlv(
            0x30,
            &[&self.version, &self.subject, &key_info, &self.attributes],
        );
        tlv(0x30, &[&info, &self.algorithm, &self.signature])
    }
}

/// The request of the realm's RPC CA, with the extensions `list`.
pub fn rpc(list: &[Vec<u8>]) -> Parts {
    Parts::of(&golden("rpc-ca.csr"), "rpc-ca", &[asking(list)])
}

/// The attribute that asks for these extensions.
pub fn asking(list: &[Vec<u8>]) -> Vec<u8> {
    let list = tlv(0x30, &[&list.concat()]);
    tlv(0x30, &[&EXTENSION_REQUEST, &tlv(0x31, &[&list])])
}

/// What an RPC CA asks for: its certificate's extensions, less the two that
/// name the root. `tests/profile.rs` compares those with ones written by
/// hand.
pub fn rpc_extensions() -> Vec<Vec<u8>> {
    let ca = Certificate::decode(pki::golden("rpc-ca.cer")).unwrap();
    let known = ca.extensions();
    let ce = |last, critical, value: &[u8]| extension(&id_ce(last), critical, value);
    vec![
        ce(19, true, known.basic_constraints.as_ref().unwrap().as_der()),
        ce(15, true, known.key_usage.as_ref().unwrap().as_der()),
        ce(17, false, known.subject_alt_name.as_ref().unwrap().as_der()),
        ce(30, true, known.name_constraints.as_ref().unwrap().as_der()),
        ce(
            37,
            false,
            known.extended_key_usage.as_ref().unwrap().as_der(),
        ),
        ce(
            32,
            false,
            known.certificate_policies.as_ref().unwrap().as_der(),
        ),
        ce(14, false, known.subject_key_id.as_ref().unwrap().as_der()),
    ]
}
