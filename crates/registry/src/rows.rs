// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The registry's own store: one row for each node, in one object of
//! [`ROWS`] slots of [`SLOT`] octets (`stored_row` of `aspis.registry/1`).
//!
//! **What counts is in the authorization tree.** A row has what the tree has
//! no field for. So one that can't be read is an empty one, with a warning,
//! and the node's next request fills it again. Only the history of its keys
//! begins anew.
//!
//! **A slot** has the record's length as a `u32` in the network's order, the
//! record, and zeros. A row has one form of octets and no other. A slot is
//! written in one change, and the object store authenticates every page that
//! it gives out (ADR 0077), so there is no checksum here.

use alloc::{boxed::Box, vec, vec::Vec};

pub use aspis_interfaces::aspis::registry::v1::types::Pending;
use aspis_interfaces::aspis::registry::v1::{MINOR, consts, types};
use aspis_object_id::{ObjectId, Uuid};
use aspis_x509::UnixTime;
use idl_rt::{
    view::{Array, Bytes, Seq},
    wire::{DecodeCx, EncodeCx, Mode, Writer, decode_all},
};

use crate::{
    history::{History, KeyHash, KnownKey},
    request::Address,
};

/// Most nodes of a realm, the founding one included.
pub const ROWS: usize = consts::MAX_NODES as usize;

/// A row's room, in octets.
pub const SLOT: usize = 24 << 10;

/// The octets of the length.
const HEAD: usize = 4;

/// The record's version.
const FORMAT: u16 = 1;

/// Which node this one says that it was before it took a new identity.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Former {
    /// That node.
    pub node: Uuid,
    /// Whether a key signed it that was known as that node's.
    pub proved: bool,
    /// When it said so.
    pub said: UnixTime,
}

/// What the registry stores of a node.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Row {
    /// The node.
    pub node: Uuid,
    /// Its genesis key, for a node that joins, until the tree has it.
    pub genesis_key: Option<Vec<u8>>,
    /// The certificate by which its genesis key vouched for its newest key,
    /// in DER.
    pub genesis_certificate: Option<Vec<u8>>,
    /// The newest key's certificate, in DER.
    pub certificate: Option<Vec<u8>>,
    /// What the tree isn't known to have yet of what this row says.
    pub pending: Option<Pending>,
    /// Who chose its newest key, while the tree isn't known to have that.
    pub chosen_by: Option<ObjectId>,
    /// Its keys.
    pub history: History,
    /// Which node it was before.
    pub former: Option<Former>,
    /// Where it may be reached.
    pub addresses: Vec<Address>,
}

impl Row {
    /// That of a node of which nothing is known.
    pub fn new(node: Uuid) -> Self {
        Self {
            node,
            genesis_key: None,
            genesis_certificate: None,
            certificate: None,
            pending: None,
            chosen_by: None,
            history: History::default(),
            former: None,
            addresses: Vec::new(),
        }
    }

    fn is_sound(&self) -> bool {
        self.history.is_sound()
            && (self.certificate.is_none() || self.history.newest().is_some())
            && self.addresses.iter().all(|address| address.port != 0)
            && self.genesis_key.as_ref().is_none_or(|key| {
                key.len() == consts::GENESIS_KEY_LEN as usize
                    && self.pending == Some(Pending::CERTIFICATE)
            })
            && self.chosen_by.is_some() == (self.pending == Some(Pending::RESUMPTION))
            && match self.pending {
                None => true,
                Some(Pending::CERTIFICATE) => {
                    self.certificate.is_some() && self.genesis_certificate.is_some()
                }
                Some(Pending::SUSPENSION) => self.history.suspended.is_some(),
                Some(Pending::RESUMPTION) => self.history.bound,
                Some(_) => false,
            }
    }

    /// The whole slot, or None if a part is out of its bounds or the row
    /// contradicts itself.
    pub fn encode(&self) -> Option<Vec<u8>> {
        if !self.is_sound() {
            return None;
        }
        let newest = self.history.newest().map(|newest| newest.key);
        let write = |known| write_key(known, newest);
        let keys: Vec<_> = self.history.keys.iter().map(write).collect();
        let others: Vec<_> = self.history.others.iter().map(write).collect();
        let addresses: Vec<_> = self.addresses.iter().map(write_address).collect();
        let history = &self.history;
        let record = types::StoredRow {
            format: FORMAT,
            node: self.node.octets(),
            genesis_key: self.genesis_key.as_deref().map(Bytes::from),
            genesis_certificate: self.genesis_certificate.as_deref().map(Bytes::from),
            certificate: self.certificate.as_deref().map(Bytes::from),
            pending: self.pending,
            chosen_by: self.chosen_by.map(|who| who.octets()),
            keys: Seq::from(&keys[..]),
            others: Seq::from(&others[..]),
            bound: history.bound,
            suspended: history.suspended,
            boots: history.boots,
            returns: history.returns,
            returned: history.returned.map(write_date),
            warning: history.warning,
            warned: history.warned.map(write_date),
            former: self.former.map(|former| types::FormerNode {
                node: former.node.octets(),
                proved: former.proved,
                said: write_date(former.said),
            }),
            addresses: Seq::from(&addresses[..]),
            unknown_: Default::default(),
        };
        let mut slot = vec![0; SLOT];
        let (head, rest) = slot.split_at_mut_checked(HEAD)?;
        let mut writer = Writer::new(rest);
        record.encode(&mut writer, &EncodeCx::ANY).ok()?;
        head.copy_from_slice(&u32::try_from(writer.len()).ok()?.to_be_bytes());
        Some(slot)
    }

    /// Reads the record in a slot, without its length. None if it is damaged
    /// or of another version.
    fn decode(octets: &[u8]) -> Option<Self> {
        let mut cx = DecodeCx::new(MINOR, Mode::Strict, 0);
        let read = decode_all(octets, &mut cx, types::StoredRow::decode).ok()?;
        let count = read.keys.iter().count();
        let keys = read.keys.iter().enumerate();
        // The last one, and no other, says that it is the newest.
        let keys = keys.map(|(n, known)| read_key(&known, n + 1 == count));
        let others = read.others.iter().map(|known| read_key(&known, false));
        let row = Self {
            node: Uuid::from_octets(read.node),
            genesis_key: read.genesis_key.as_ref().map(|key| key.to_vec()),
            genesis_certificate: read.genesis_certificate.as_ref().map(|c| c.to_vec()),
            certificate: read.certificate.as_ref().map(|c| c.to_vec()),
            pending: read.pending,
            chosen_by: read.chosen_by.map(ObjectId::from_octets),
            history: History {
                keys: keys.collect::<Option<_>>()?,
                others: others.collect::<Option<_>>()?,
                bound: read.bound,
                suspended: read.suspended,
                boots: read.boots,
                returns: read.returns,
                returned: maybe(read.returned.as_ref(), read_date)?,
                warning: read.warning,
                warned: maybe(read.warned.as_ref(), read_date)?,
            },
            former: maybe(read.former.as_ref(), |former| {
                Some(Former {
                    node: Uuid::from_octets(former.node),
                    proved: former.proved,
                    said: read_date(&former.said)?,
                })
            })?,
            addresses: read.addresses.iter().map(|a| read_address(&a)).collect(),
        };
        (read.format == FORMAT && row.is_sound()).then_some(row)
    }
}

/// What a slot holds.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Slot {
    /// Nothing: it is all zeros.
    Empty,
    /// A row.
    Row(Box<Row>),
    /// Something that isn't a row. It counts as empty, with a warning.
    Damaged,
}

impl Slot {
    /// Reads a slot of [`SLOT`] octets.
    pub fn read(octets: &[u8]) -> Self {
        match Self::parts(octets) {
            Some((0, _, true)) => Self::Empty,
            Some((_, record, true)) => match Row::decode(record) {
                Some(row) => Self::Row(Box::new(row)),
                None => Self::Damaged,
            },
            _ => Self::Damaged,
        }
    }

    /// The record's length, the record, and whether nothing follows it.
    fn parts(octets: &[u8]) -> Option<(usize, &[u8], bool)> {
        if octets.len() != SLOT {
            return None;
        }
        let (head, rest) = octets.split_first_chunk::<HEAD>()?;
        let len = usize::try_from(u32::from_be_bytes(*head)).ok()?;
        let (record, zeros) = rest.split_at_checked(len)?;
        Some((len, record, zeros.iter().all(|octet| *octet == 0)))
    }
}

/// All rows, as they are in the store.
#[derive(Debug)]
pub struct Rows {
    slots: Vec<Option<Row>>,
}

impl Default for Rows {
    fn default() -> Self {
        Self::new()
    }
}

impl Rows {
    /// With every slot empty.
    pub fn new() -> Self {
        Self {
            slots: vec![None; ROWS],
        }
    }

    /// Takes the slot `n` as it was read. False if it is damaged, or has a
    /// node that another slot has already: then it counts as empty, and the
    /// log is to say so.
    #[must_use = "a damaged slot is worth a warning"]
    pub fn load(&mut self, n: usize, octets: &[u8]) -> bool {
        match Slot::read(octets) {
            Slot::Empty => true,
            Slot::Row(row) => self.put(n, *row),
            Slot::Damaged => false,
        }
    }

    /// The node's row, and its slot.
    pub fn find(&self, node: &Uuid) -> Option<(usize, &Row)> {
        self.all().find(|(_, row)| row.node == *node)
    }

    /// Every row, with its slot.
    pub fn all(&self) -> impl Iterator<Item = (usize, &Row)> {
        let slots = self.slots.iter().enumerate();
        slots.filter_map(|(n, row)| Some((n, row.as_ref()?)))
    }

    /// The first slot that has no row.
    pub fn free(&self) -> Option<usize> {
        self.slots.iter().position(Option::is_none)
    }

    /// Takes a row that was stored in the slot `n`. False if there is no such
    /// slot, or another one has the node.
    #[must_use = "the row may not have been taken"]
    pub fn put(&mut self, n: usize, row: Row) -> bool {
        if self.find(&row.node).is_some_and(|(at, _)| at != n) {
            return false;
        }
        let Some(slot) = self.slots.get_mut(n) else {
            return false;
        };
        *slot = Some(row);
        true
    }

    /// The slot `n` was stored as zeros.
    pub fn end(&mut self, n: usize) {
        if let Some(slot) = self.slots.get_mut(n) {
            *slot = None;
        }
    }

    /// Whether the key is known as one of another node than this one. No two
    /// nodes have one key, so it can't be this one's.
    pub fn is_anothers(&self, node: &Uuid, key: &KeyHash) -> bool {
        self.all()
            .any(|(_, row)| row.node != *node && row.history.knows(key))
    }
}

/// `read` of a value that may be absent. None if it is there and can't be
/// read.
fn maybe<T, U>(from: Option<&T>, read: impl Fn(&T) -> Option<U>) -> Option<Option<U>> {
    match from {
        Some(from) => read(from).map(Some),
        None => Some(None),
    }
}

fn write_date(date: UnixTime) -> types::Date {
    types::Date {
        seconds: date.seconds(),
        nanos: 0,
    }
}

/// A row's dates are whole seconds.
fn read_date(date: &types::Date) -> Option<UnixTime> {
    match date.nanos {
        0 => UnixTime::new(date.seconds).ok(),
        _ => None,
    }
}

fn write_address(address: &Address) -> types::Address<'_> {
    types::Address {
        ip: Array(Seq::from(&address.ip[..])),
        port: address.port,
    }
}

/// An address for the wire, which borrows nothing.
pub(crate) fn owned_address(address: &Address) -> types::Address<'static> {
    types::Address {
        ip: Array(Seq::Owned(address.ip.to_vec())),
        port: address.port,
    }
}

/// A key for the wire, likewise.
pub(crate) fn owned_key(known: &KnownKey, newest: Option<KeyHash>) -> types::KnownKey<'static> {
    types::KnownKey {
        key: Array(Seq::Owned(known.key.to_vec())),
        newest: newest == Some(known.key),
        left: known.left.map(write_date),
        asked: write_date(known.asked),
        address: known.address.as_ref().map(owned_address),
    }
}

fn read_address(from: &types::Address<'_>) -> Address {
    Address {
        ip: read_array(&from.ip),
        port: from.port,
    }
}

fn write_key(known: &KnownKey, newest: Option<KeyHash>) -> types::KnownKey<'_> {
    types::KnownKey {
        key: Array(Seq::from(&known.key[..])),
        newest: newest == Some(known.key),
        left: known.left.map(write_date),
        asked: write_date(known.asked),
        address: known.address.as_ref().map(write_address),
    }
}

fn read_key(from: &types::KnownKey<'_>, newest: bool) -> Option<KnownKey> {
    let address = from.address.as_ref().map(read_address);
    let known = KnownKey {
        key: read_array(&from.key),
        left: maybe(from.left.as_ref(), read_date)?,
        asked: read_date(&from.asked)?,
        address,
    };
    let has_port = address.is_none_or(|address| address.port != 0);
    (from.newest == newest && has_port).then_some(known)
}

fn read_array<const M: usize, const N: u32>(from: &Array<'_, u8, N>) -> [u8; M] {
    const { assert!(M == N as usize) };
    let mut octets = [0; M];
    for (to, octet) in octets.iter_mut().zip(from.iter()) {
        *to = octet;
    }
    octets
}
