// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What a request for a node's certificate (`enroll` and `renew` of
//! `aspis.ca/1`) proves by itself, with nothing but the realm's name and the
//! date.
//!
//! **Three keys take part.** The node's genesis key, whose hash is the node's
//! authority, says in a certificate that the new key is its node's operational
//! key. The new key signs the signing request, so whoever asks has it, and
//! says which node's CA the request is for. And the operational key that the
//! node had before may name the new one.
//!
//! **A request counts at one CA alone.** Whoever poses as the realm's CA has
//! another node's certificate, so what it was sent is for that node. It can't
//! send it on, nor keep it until the node has another key: here that would
//! look like a copy of the node.
//!
//! **It doesn't prove that the request is new,** nor that the node may have a
//! certificate. This CA may hear the same one again. The registry's memory of
//! keys answers that, and it isn't here.

use alloc::vec::Vec;

use aspis_crypto::{
    composite::{CompositeSignature, CompositeVerifyingKey},
    hash::sha3_256,
};
use aspis_interfaces::aspis::ca::v1::{MINOR, types};
use aspis_keys::{Asking, Succession, asking, succession};
use aspis_object_id::Uuid;
use aspis_x509::{Certificate, RealmDomain, Request, UnixTime, genesis::verify_genesis};
use idl_rt::wire::{DecodeCx, Mode, decode_all};

/// The longest request, in octets.
pub const MAX_REQUEST: usize = 32 << 10;

/// Why a request is refused. All but [`Refusal::NoDate`] are one answer to
/// the caller, `refused`: nobody learns which proof failed. The log may say
/// it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Refusal {
    /// There is no date, so nothing was looked at. The answer is `not_now`.
    NoDate,
    /// It is too long, isn't a request, or has an address without a port.
    Malformed,
    /// The genesis key, or its certificate for the new key.
    Genesis,
    /// The signing request, or it is by another key than the certificate's.
    SigningRequest,
    /// The new key didn't say that the request is for this CA.
    OtherCa,
    /// The statement of the earlier key: what it says, or its signature.
    Statement,
}

/// Where a node may be reached. A hint, and nobody proved it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Address {
    /// The IPv6 address.
    pub ip: [u8; 16],
    /// The UDP port, never 0.
    pub port: u16,
}

/// The operational key that the node had before, as that key said itself.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Earlier {
    /// The node that had it: this one, or the one that this node was before
    /// it took a new identity.
    pub node: Uuid,
    /// The SHA3-256 of its public half.
    pub key: [u8; 32],
}

/// What a request proves.
#[derive(Debug)]
#[must_use = "it says which node asks, and for which key"]
pub struct Proven {
    /// The node: its genesis key's authority.
    pub node: Uuid,
    /// The genesis key.
    pub genesis_key: CompositeVerifyingKey,
    /// The genesis key's certificate, in DER. The tree has its hash for a node
    /// that was admitted.
    pub genesis_certificate: Vec<u8>,
    /// The new key, which whoever asks has.
    pub key: CompositeVerifyingKey,
    /// The earlier key, if the request has a statement by one.
    pub earlier: Option<Earlier>,
    /// How often the node has started, as it says itself.
    pub boots: u64,
    /// Whether that includes the present start, as it says itself.
    pub counted: bool,
    /// Where it says that it is.
    pub addresses: Vec<Address>,
}

/// Reads a request's octets, and checks it.
pub fn read(
    octets: &[u8],
    realm: &RealmDomain,
    ca: Uuid,
    now: Option<UnixTime>,
) -> Result<Proven, Refusal> {
    // Without a date nothing can be said, so nothing is looked at.
    if now.is_none() {
        return Err(Refusal::NoDate);
    }
    if octets.len() > MAX_REQUEST {
        return Err(Refusal::Malformed);
    }
    let mut cx = DecodeCx::new(MINOR, Mode::Tolerant, 0);
    let request =
        decode_all(octets, &mut cx, types::Request::decode).map_err(|_| Refusal::Malformed)?;
    check(&request, realm, ca, now)
}

/// Checks a request for a certificate in `realm`, by the CA on the node `ca`,
/// at the time `now`: what is cheap first, and at most four signatures.
pub fn check(
    request: &types::Request<'_>,
    realm: &RealmDomain,
    ca: Uuid,
    now: Option<UnixTime>,
) -> Result<Proven, Refusal> {
    let now = now.ok_or(Refusal::NoDate)?;
    let addresses: Vec<_> = request
        .addresses
        .iter()
        .map(|address| {
            let mut ip = [0; 16];
            for (to, from) in ip.iter_mut().zip(address.ip.iter()) {
                *to = from;
            }
            Address {
                ip,
                port: address.port,
            }
        })
        .collect();
    if addresses.iter().any(|address| address.port == 0) {
        return Err(Refusal::Malformed);
    }

    let genesis_key = CompositeVerifyingKey::from_bytes(&request.genesis_key);
    let genesis_key = genesis_key.map_err(|_| Refusal::Genesis)?;
    let certificate =
        Certificate::decode(&request.genesis_certificate).map_err(|_| Refusal::Genesis)?;
    let signing_request =
        Request::decode(&request.signing_request).map_err(|_| Refusal::SigningRequest)?;
    // It refuses a certificate for the genesis key itself.
    let statement =
        verify_genesis(&certificate, &genesis_key, realm, now).map_err(|_| Refusal::Genesis)?;
    let (node, key) = (statement.node(), statement.key().clone());
    let own = signing_request
        .verify()
        .map_err(|_| Refusal::SigningRequest)?;
    if own != key {
        return Err(Refusal::SigningRequest);
    }
    let said = Asking::new(ca, node, &key.to_bytes()).encode();
    let asking = CompositeSignature::from_bytes(&request.asking);
    let (Some(said), Ok(asking)) = (said, asking) else {
        return Err(Refusal::OtherCa);
    };
    key.verify(&said, asking::CONTEXT, &asking)
        .map_err(|_| Refusal::OtherCa)?;
    let earlier = match &request.earlier {
        Some(earlier) => Some(check_earlier(earlier, realm, node, &key).ok_or(Refusal::Statement)?),
        None => None,
    };
    Ok(Proven {
        node,
        genesis_key,
        genesis_certificate: request.genesis_certificate.to_vec(),
        key,
        earlier,
        boots: request.boots,
        counted: request.counted,
        addresses,
    })
}

/// The earlier key, if it says of `new` that it is the next key of `node`.
fn check_earlier(
    earlier: &types::EarlierKey<'_>,
    realm: &RealmDomain,
    node: Uuid,
    new: &CompositeVerifyingKey,
) -> Option<Earlier> {
    let said = Succession::decode(&earlier.statement)?;
    let new = new.to_bytes();
    let right = said.realm == *realm && said.present == node && said.key == sha3_256(&new);
    // A key that names itself says nothing.
    if !right || earlier.public_key[..] == new[..] {
        return None;
    }
    let key = CompositeVerifyingKey::from_bytes(&earlier.public_key).ok()?;
    let signature = CompositeSignature::from_bytes(&earlier.signature).ok()?;
    key.verify(&earlier.statement, succession::CONTEXT, &signature)
        .ok()?;
    Some(Earlier {
        node: said.earlier,
        key: sha3_256(&earlier.public_key),
    })
}
