// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The one record that a node keeps about its place in the realm (`stored` of
//! `aspis.identity/1`). It is written in one change each time, and it holds no
//! secret.

use alloc::vec::Vec;
use core::net::Ipv6Addr;

use aspis_crypto::hash::sha3_256;
use aspis_interfaces::aspis::identity::v1::{MINOR, consts, types};
use aspis_object_id::{ObjectId, Uuid};
use aspis_x509::{Certificate, RealmDomain, UnixTime, Validity};
use idl_rt::{
    view::{Seq, Str},
    wire::{DecodeCx, EncodeCx, Mode, decode_all},
};

use crate::octets::{array, bytes, encode, from_array};

/// The record's version.
const FORMAT: u16 = 1;

/// Most addresses of the founding node.
pub const MAX_ADDRESSES: usize = consts::MAX_ADDRESSES as usize;

/// The longest that an old key goes on after the new certificate is there, in
/// seconds, which is the longest that a realm may set (ADR 0084).
pub const MAX_STALENESS: u32 = 86_400;

/// Where a node may be reached.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Address {
    /// The IPv6 address.
    pub ip: Ipv6Addr,
    /// The UDP port.
    pub port: u16,
}

impl Address {
    /// Whether a node can have it: not a group, `::`, `::1` or an IPv4
    /// address in IPv6's form, and not port 0.
    pub fn is_good(&self) -> bool {
        self.port != 0
            && !self.ip.is_multicast()
            && !self.ip.is_unspecified()
            && !self.ip.is_loopback()
            && self.ip.to_ipv4_mapped().is_none()
    }
}

/// A certificate, and the key that it is for.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Kept {
    /// The operational key.
    pub key: ObjectId,
    /// The SHA3-256 of its public half.
    pub key_hash: [u8; 32],
    /// In DER.
    pub certificate: Vec<u8>,
    /// That of the CA. None for the founding node's first one, which its own
    /// genesis key signed.
    pub ca_certificate: Option<Vec<u8>>,
    /// From when on the node asks for the next one.
    pub renew_at: i64,
    /// The certificate's own dates, which aren't stored beside it.
    dates: Validity,
}

impl Kept {
    /// The certificate for this key. The date from which it is renewed is
    /// somewhere from 40% to 50% of the way through its life. **It follows
    /// from the certificate's own octets,** which has the CA's random serial
    /// number and signature. So nodes that joined at one time don't all come
    /// back at one time, and a node that starts again finds the same date.
    ///
    /// None if it isn't a certificate.
    pub fn new(
        key: ObjectId,
        key_hash: [u8; 32],
        certificate: Vec<u8>,
        ca_certificate: Option<Vec<u8>>,
    ) -> Option<Self> {
        let dates = *Certificate::decode(&certificate).ok()?.validity();
        let [a, b, c, d, ..] = sha3_256(&certificate);
        let tenth = dates.seconds() / 10;
        let drawn = i64::from(u32::from_be_bytes([a, b, c, d])) % (tenth + 1);
        let renew_at = match ca_certificate {
            Some(_) => dates.not_before().seconds() + 4 * tenth + drawn,
            // The founding node's first one is replaced at once.
            None => dates.not_before().seconds(),
        };
        Some(Self {
            key,
            key_hash,
            certificate,
            ca_certificate,
            renew_at,
            dates,
        })
    }

    /// Its first and last second.
    pub const fn dates(&self) -> &Validity {
        &self.dates
    }

    fn read(from: &types::StoredCertificate<'_>) -> Option<Self> {
        let mut kept = Self::new(
            ObjectId::from_octets(from.key),
            from_array(&from.key_hash),
            from.certificate.to_vec(),
            from.ca_certificate.as_ref().map(|c| c.to_vec()),
        )?;
        kept.renew_at = UnixTime::new(from.renew_at.seconds).ok()?.seconds();
        Some(kept)
    }

    fn write(&self) -> types::StoredCertificate<'_> {
        types::StoredCertificate {
            key: self.key.octets(),
            key_hash: array(&self.key_hash),
            certificate: bytes(&self.certificate),
            ca_certificate: self.ca_certificate.as_deref().map(bytes),
            renew_at: types::Date {
                seconds: self.renew_at,
                nanos: 0,
            },
        }
    }
}

/// What the node knows of its realm, from an answer that was checked.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Realm {
    /// Its object ID.
    pub id: ObjectId,
    /// The root's own certificate, in DER.
    pub root_certificate: Vec<u8>,
    /// The number of the tree's key in the last answer that was checked. The
    /// fields about the tree are of that key. **They say nothing while
    /// [`Stored::key_number`] is higher:** the realm was repaired then, by
    /// what a person says.
    pub key_number: u32,
    /// The highest number of a CRL (certificate revocation list) that was
    /// seen.
    pub crl_number: u64,
    /// The SHA3-256 of the tree key's certificate that was accepted last.
    /// None on a founding node that has only what the ceremony left.
    pub tree_certificate: Option<[u8; 32]>,
    /// The epoch and the hash of the last signed root, if there was one.
    pub root: Option<(u64, [u8; 32])>,
    /// The key of that number has signed two histories.
    pub forked: bool,
    /// How long an old key goes on, in seconds.
    pub staleness_s: u32,
    /// The realm's emergency public key.
    pub emergency: Option<Vec<u8>>,
    /// The realm's founding node, which has the registry and issues the
    /// certificates. None on that node itself.
    pub registry: Option<ObjectId>,
}

impl Realm {
    fn read(from: &types::StoredRealm<'_>) -> Option<Self> {
        let root = match (from.epoch, &from.root) {
            (0, None) => None,
            (epoch @ 1.., Some(hash)) => Some((epoch, from_array(hash))),
            _ => return None,
        };
        let sound = (1..=MAX_STALENESS).contains(&from.staleness_s)
            && from
                .emergency
                .as_ref()
                .is_none_or(|key| key.len() == consts::EMERGENCY_KEY_LEN as usize);
        sound.then(|| Self {
            id: ObjectId::from_octets(from.realm),
            root_certificate: from.root_certificate.to_vec(),
            key_number: from.key_number,
            crl_number: from.crl_number,
            tree_certificate: from.tree_certificate.as_ref().map(from_array),
            root,
            forked: from.forked,
            staleness_s: from.staleness_s,
            emergency: from.emergency.as_ref().map(|key| key.to_vec()),
            registry: from.registry.map(ObjectId::from_octets),
        })
    }

    fn write(&self) -> types::StoredRealm<'_> {
        types::StoredRealm {
            realm: self.id.octets(),
            root_certificate: bytes(&self.root_certificate),
            key_number: self.key_number,
            crl_number: self.crl_number,
            tree_certificate: self.tree_certificate.as_ref().map(|hash| array(hash)),
            epoch: self.root.map_or(0, |(epoch, _)| epoch),
            root: self.root.as_ref().map(|(_, hash)| array(hash)),
            forked: self.forked,
            staleness_s: self.staleness_s,
            emergency: self.emergency.as_deref().map(bytes),
            registry: self.registry.map(|node| node.octets()),
        }
    }
}

/// The record.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Stored {
    /// The authority that the node had when this was written.
    pub node: Uuid,
    /// Whether the node founded the realm.
    pub founding: bool,
    /// The realm's domain name.
    pub domain: RealmDomain,
    /// Its fingerprint.
    pub fingerprint: [u8; 32],
    /// The lowest number of the tree's key that the node accepts.
    pub key_number: u32,
    /// Where the founding node may be reached.
    pub addresses: Vec<Address>,
    /// None until the node has its first certificate.
    pub realm: Option<Realm>,
    /// The certificate in use.
    pub current: Option<Kept>,
    /// The certificate of the key that is to take its place.
    pub next: Option<Kept>,
    /// The identity that a person ended.
    pub ended: Option<Uuid>,
}

impl Stored {
    /// Whether the node waits for a person to say which realm it is to join.
    /// Its former identity was ended by a person, and nobody has asked the
    /// new one to join anything.
    pub fn is_waiting(&self) -> bool {
        self.ended.is_some_and(|ended| ended != self.node)
    }

    /// Whether what is known of the realm's tree still counts.
    pub fn knows_the_tree(&self) -> bool {
        let is_of_it = |realm: &Realm| realm.key_number >= self.key_number;
        self.realm.as_ref().is_some_and(is_of_it)
    }

    /// The octets, or None if a part is out of its bounds.
    pub fn encode(&self) -> Option<Vec<u8>> {
        let ips: Vec<_> = self.addresses.iter().map(|a| a.ip.octets()).collect();
        let all = self.addresses.iter().zip(&ips);
        let addresses: Vec<_> = all
            .map(|(address, ip)| types::Address {
                ip: array(ip),
                port: address.port,
            })
            .collect();
        let record = types::Stored {
            format: FORMAT,
            node: self.node.octets(),
            founding: self.founding,
            domain: Str::Borrowed(self.domain.as_str()),
            fingerprint: array(&self.fingerprint),
            key_number: self.key_number,
            addresses: Seq::from(&addresses[..]),
            realm: self.realm.as_ref().map(Realm::write),
            current: self.current.as_ref().map(Kept::write),
            next: self.next.as_ref().map(Kept::write),
            ended: self.ended.map(|node| node.octets()),
            unknown_: Default::default(),
        };
        encode(|w| record.encode(w, &EncodeCx::ANY))
    }

    /// Reads a record. None if it is damaged or of another version. **It is
    /// then never written over,** since a later version may have written it.
    pub fn decode(octets: &[u8]) -> Option<Self> {
        let mut cx = DecodeCx::new(MINOR, Mode::Strict, 0);
        let read = decode_all(octets, &mut cx, types::Stored::decode).ok()?;
        // A part that is there and can't be read makes the record a bad one.
        let realm = match &read.realm {
            Some(realm) => Some(Realm::read(realm)?),
            None => None,
        };
        let kept = |from: &Option<types::StoredCertificate<'_>>| match from {
            Some(from) => Kept::read(from).map(Some),
            None => Some(None),
        };
        let stored = Self {
            node: Uuid::from_octets(read.node),
            founding: read.founding,
            domain: RealmDomain::parse(&read.domain).ok()?,
            fingerprint: from_array(&read.fingerprint),
            key_number: read.key_number,
            addresses: read.addresses.iter().map(|a| read_address(&a)).collect(),
            realm,
            current: kept(&read.current)?,
            next: kept(&read.next)?,
            ended: read.ended.map(Uuid::from_octets),
        };
        let numbers = |realm: &Realm| (1..=stored.key_number).contains(&realm.key_number);
        let sound = read.format == FORMAT
            && stored.key_number != 0
            && stored.realm.as_ref().is_none_or(numbers)
            && stored.addresses.iter().all(Address::is_good)
            && (stored.realm.is_some() || (stored.current.is_none() && stored.next.is_none()));
        sound.then_some(stored)
    }
}

fn read_address(from: &types::Address<'_>) -> Address {
    Address {
        ip: Ipv6Addr::from(from_array::<16, 16>(&from.ip)),
        port: from.port,
    }
}
