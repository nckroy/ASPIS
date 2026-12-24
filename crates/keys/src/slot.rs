// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The genesis slot (ADR 0077, rule 4; ADR 0086, rule 2): the node's identity, the key that
//! each row of the key table is encrypted under, what tells this machine from a
//! copy of its disk, the public key that copies of crashed servers' memory are
//! encrypted to, and which row holds the next operational key.

use alloc::{boxed::Box, vec::Vec};
use core::num::NonZeroU32;

use aspis_crypto::composite::{CompositeSigningKey, PUBLIC_KEY_LEN};
use aspis_interfaces::aspis::keys::record::v1::{consts, types};
use aspis_object_id::{ObjectId, Uuid, authority};
use aspis_x509::RealmDomain;
use idl_rt::{
    view::{Bytes, Seq, Str, Unknown as Later},
    wire::{EncodeCx, Writer},
};

use crate::{
    FORMAT, ROWS,
    emergency::{Emergency, EmergencyKey},
    octets::{ALGORITHM, Head, Unknown, array, array_into, ascending, decode, measure},
    secret::{PrivateKey, Record, WrappingKey},
};

/// The longest record that the slot takes.
pub const MAX_LEN: usize = 8192;
/// Most former authorities that a slot keeps.
pub const MAX_FORMER: usize = consts::MAX_FORMER as usize;
/// The longest serial of a disk, in octets.
pub const MAX_SERIAL: usize = 20;

/// Why a slot can't be used. No case is ever written over.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SlotError {
    /// It is longer than [`MAX_LEN`].
    Length,
    /// A later version may have written it.
    Unknown(Unknown),
    /// It isn't a slot's record, or a part of it is out of its bounds.
    Malformed,
    /// The authority isn't the one that the public key gives.
    Authority,
    /// The private and the public key aren't one pair.
    Key,
}

/// The signs that this machine is still the one that wrote the slot. Each is
/// absent if there was nothing to see.
#[derive(Clone, Default, PartialEq, Eq, Debug)]
pub struct Signs {
    /// The disk's serial, of 1 to [`MAX_SERIAL`] octets.
    pub disk_serial: Option<Vec<u8>>,
    /// Which generation of a virtual machine this is.
    pub vm_generation: Option<[u8; 16]>,
}

/// Each row's wrapping key, for the rows that have a key.
#[derive(Default, Debug)]
pub struct WrappingKeys([Option<WrappingKey>; ROWS]);

impl WrappingKeys {
    /// The wrapping key of a row, if it has one.
    pub fn get(&self, row: usize) -> Option<&WrappingKey> {
        self.0.get(row)?.as_ref()
    }

    /// Gives a row a wrapping key, or takes it away. What was there is
    /// cleared. False if there is no such row.
    pub fn set(&mut self, row: usize, key: Option<WrappingKey>) -> bool {
        match self.0.get_mut(row) {
            Some(place) => {
                *place = key;
                true
            }
            None => false,
        }
    }

    /// The same keys again, for a slot that takes this one's place.
    pub fn again(&self) -> Self {
        Self(
            self.0
                .each_ref()
                .map(|k| k.as_ref().map(WrappingKey::again)),
        )
    }

    /// The rows that have one, with their keys.
    fn held(&self) -> impl Iterator<Item = (u8, &WrappingKey)> {
        (0..)
            .zip(&self.0)
            .filter_map(|(row, key)| Some((row, key.as_ref()?)))
    }
}

/// The genesis slot's contents.
#[derive(Debug)]
pub struct Slot {
    private_key: PrivateKey,
    public_key: Vec<u8>,
    authority: Uuid,
    /// Each row's wrapping key.
    pub wrapping_keys: WrappingKeys,
    /// How many authorities this volume has had, this one too. It is above
    /// the number of `former` ones.
    pub incarnation: NonZeroU32,
    /// How many times this machine started with this slot.
    pub boots: u64,
    /// The next start makes a new identity, whatever else it sees.
    pub must_renew: bool,
    /// The authorities before this one, the newest first, at most
    /// [`MAX_FORMER`].
    pub former: Vec<Uuid>,
    /// What tells this machine from another.
    pub signs: Signs,
    /// The key table's ID, once there is one.
    pub key_table: Option<ObjectId>,
    /// The realm that this identity was first certified for.
    pub realm: Option<RealmDomain>,
    /// The emergency public key, once the node has one: copies of crashed
    /// servers' memory are encrypted to it (ADR 0098, rule 3). A later
    /// identity keeps it, unless it is certified for another realm. Whoever
    /// writes the disk can't put one of their own here: the tag of the store's
    /// root record covers the whole slot, under the volume's key. They can put
    /// an older slot of this volume back, with the key that it had.
    pub emergency: Option<Emergency>,
    /// The row of the operational key that is to take the present one's
    /// place, below [`ROWS`]. If that row has no key, neither is there a next
    /// one.
    pub next: Option<u8>,
}

impl Slot {
    /// A slot for a genesis key that was just made: the volume's first
    /// identity, with nothing else in it.
    pub fn new(genesis: &CompositeSigningKey) -> Self {
        Self::of(PrivateKey::of(genesis), &genesis.verifying_key().to_bytes())
    }

    /// The same, from the octets of the genesis key's two halves.
    pub fn of(private_key: PrivateKey, public_key: &[u8; PUBLIC_KEY_LEN]) -> Self {
        Self {
            private_key,
            authority: authority::node(public_key),
            public_key: public_key.to_vec(),
            wrapping_keys: WrappingKeys::default(),
            incarnation: NonZeroU32::MIN,
            boots: 0,
            must_renew: false,
            former: Vec::new(),
            signs: Signs::default(),
            key_table: None,
            realm: None,
            emergency: None,
            next: None,
        }
    }

    /// Reads a slot's record, and checks all of it but the pair of keys,
    /// which [`Slot::open`] does. The order is the length, the format's
    /// version, the sealing method, the algorithm, the rest, and the
    /// authority against the public key.
    pub fn decode(octets: &[u8]) -> Result<Self, SlotError> {
        if octets.len() > MAX_LEN {
            return Err(SlotError::Length);
        }
        let head = Head::read(octets).ok_or(SlotError::Malformed)?;
        if head.format != FORMAT {
            return Err(SlotError::Unknown(Unknown::Format(head.format)));
        }
        if head.octet != types::Sealing::NONE.0 {
            return Err(SlotError::Unknown(Unknown::Sealing(head.octet)));
        }
        if head.algorithm != ALGORITHM.0 {
            return Err(SlotError::Unknown(Unknown::Algorithm(head.algorithm)));
        }
        let record = decode(octets, types::GenesisRecord::decode).ok_or(SlotError::Malformed)?;
        let slot = Self::from_record(&record).ok_or(SlotError::Malformed)?;
        let public_key: &[u8; PUBLIC_KEY_LEN] = slot
            .public_key
            .as_slice()
            .try_into()
            .map_err(|_| SlotError::Malformed)?;
        if authority::node(public_key) != slot.authority {
            return Err(SlotError::Authority);
        }
        Ok(slot)
    }

    /// Opens the genesis key, for the statement that certifies the
    /// operational one. It is refused unless it belongs to the public key.
    /// Whoever loads a slot does this once, so that a damaged key shows at
    /// the start, and drops the key.
    pub fn open(&self) -> Result<Box<CompositeSigningKey>, SlotError> {
        self.private_key
            .open(&self.public_key)
            .ok_or(SlotError::Key)
    }

    /// The genesis private key's octets.
    pub(crate) const fn private_key(&self) -> &PrivateKey {
        &self.private_key
    }

    /// The same slot again, to be changed and then stored in its place.
    pub(crate) fn again(&self) -> Self {
        Self {
            private_key: self.private_key.again(),
            public_key: self.public_key.clone(),
            wrapping_keys: self.wrapping_keys.again(),
            former: self.former.clone(),
            signs: self.signs.clone(),
            realm: self.realm.clone(),
            emergency: self.emergency.clone(),
            ..*self
        }
    }

    /// The node's authority.
    pub const fn authority(&self) -> Uuid {
        self.authority
    }

    /// The genesis public key's octets.
    pub fn public_key(&self) -> &[u8] {
        &self.public_key
    }

    /// The record's octets, or None if a field is out of its bounds. They
    /// hold every secret of the node.
    pub fn encode(&self) -> Option<Record> {
        if !self.is_sound() {
            return None;
        }
        let keys: Vec<types::WrappingKey<'_>> = self
            .wrapping_keys
            .held()
            .map(|(row, key)| types::WrappingKey {
                row,
                key: array(key.octets()),
            })
            .collect();
        let former: Vec<[u8; Uuid::LEN]> = self.former.iter().map(Uuid::octets).collect();
        let record = types::GenesisRecord {
            format: FORMAT,
            sealing: types::Sealing::NONE,
            algorithm: ALGORITHM,
            authority: self.authority.octets(),
            private_key: Bytes::Borrowed(self.private_key.octets()),
            public_key: Bytes::Borrowed(&self.public_key),
            wrapping_keys: Seq::Slice(&keys),
            incarnation: self.incarnation.get(),
            boots: self.boots,
            must_renew: self.must_renew,
            former: Seq::Slice(&former),
            disk_serial: self.signs.disk_serial.as_deref().map(Bytes::Borrowed),
            vm_generation: self
                .signs
                .vm_generation
                .as_ref()
                .map(|g| Bytes::from(&g[..])),
            key_table: self.key_table.as_ref().map(ObjectId::octets),
            realm: self.realm.as_ref().map(|r| Str::Borrowed(r.as_str())),
            emergency: self.emergency.as_ref().map(|e| types::Emergency {
                realm: Str::Borrowed(e.realm.as_str()),
                key: Bytes::Borrowed(e.key.octets()),
            }),
            next: self.next,
            unknown_: Later::default(),
        };
        let mut out = Record::zeros(measure(|w| record.encode(w, &EncodeCx::ANY))?);
        record
            .encode(&mut Writer::new(out.octets_mut()), &EncodeCx::ANY)
            .ok()?;
        Some(out)
    }

    /// What a record holds, if each field is within its bounds.
    fn from_record(record: &types::GenesisRecord<'_>) -> Option<Self> {
        let mut wrapping_keys = WrappingKeys::default();
        if !ascending(&record.wrapping_keys, |k| k.row) {
            return None;
        }
        for held in record.wrapping_keys.iter() {
            let mut key = Record::zeros(aspis_crypto::aead::KEY_LEN);
            array_into(&held.key, key.octets_mut());
            let key = WrappingKey::copied(key.octets())?;
            if !wrapping_keys.set(usize::from(held.row), Some(key)) {
                return None;
            }
        }
        let vm_generation = match &record.vm_generation {
            Some(octets) => Some(<[u8; 16]>::try_from(&octets[..]).ok()?),
            None => None,
        };
        let realm = match &record.realm {
            Some(text) => Some(RealmDomain::parse(text).ok()?),
            None => None,
        };
        let emergency = match &record.emergency {
            Some(held) => Some(Emergency {
                realm: RealmDomain::parse(&held.realm).ok()?,
                key: EmergencyKey::new(&held.key)?,
            }),
            None => None,
        };
        let slot = Self {
            private_key: PrivateKey::copied(&record.private_key)?,
            public_key: record.public_key.to_vec(),
            authority: Uuid::from_octets(record.authority),
            wrapping_keys,
            incarnation: NonZeroU32::new(record.incarnation)?,
            boots: record.boots,
            must_renew: record.must_renew,
            former: record.former.iter().map(Uuid::from_octets).collect(),
            signs: Signs {
                disk_serial: record.disk_serial.as_ref().map(|s| s.to_vec()),
                vm_generation,
            },
            key_table: record.key_table.map(ObjectId::from_octets),
            realm,
            emergency,
            next: record.next,
        };
        slot.is_sound().then_some(slot)
    }

    /// Whether the fields that anybody may set are within their bounds.
    fn is_sound(&self) -> bool {
        let former = self.former.len();
        former <= MAX_FORMER
            && u32::try_from(former).is_ok_and(|n| n < self.incarnation.get())
            && self
                .former
                .iter()
                .all(|a| a.is_v8() && *a != self.authority)
            && self
                .signs
                .disk_serial
                .as_ref()
                .is_none_or(|s| (1..=MAX_SERIAL).contains(&s.len()))
            && self.next.is_none_or(|row| usize::from(row) < ROWS)
    }
}
