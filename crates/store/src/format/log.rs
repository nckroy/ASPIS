// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The intent log: what was committed since the last checkpoint (ADR 0077,
//! rules 2 to 4).
//!
//! | Octets | Field |
//! |---|---|
//! | 0–15 | the claim: SHA3-256 of `aspis-store-clm1`, the volume's key, the address, the base and the index (u64 each), its first 16 octets |
//! | 16 | flags, u8: 1 the first block of a transaction, 2 the last |
//! | 17 | zero |
//! | 18–19 | the number of items, u16 |
//! | 20–21 | the octets of items, u16 |
//! | 22–23 | zero |
//! | 24–31 | the base generation, u64: the root record's that the log starts from |
//! | 32–39 | the block's index in the log, u64, from 0 |
//! | 40–47 | the block's own address, u64 |
//! | 48–55 | the next block's address, u64 |
//! | 56–63 | zero |
//! | 64–4063 | the items, packed, then zeros |
//! | 4064–4079 | the block's number, masked ([`seal`](mod@crate::seal)) |
//! | 4080–4095 | its tag |
//!
//! **Octets 16 to 4,063 are encrypted.** What is bound to them is
//! `aspis-store-log1`, the volume's UUID, the chain's last value (32
//! octets), the address, the base and the index, 88 octets.
//!
//! **The chain.** A block's last 32 octets, as they are on the disk, are
//! the chain's next value. The chain starts from the checksum of the root
//! record, so a log that another record left at the same addresses, even
//! one of the same generation, never follows this one.
//!
//! **The claim** says, to somebody with the key, that a block which doesn't
//! open was meant for this place in this log. So a mount can tell a log
//! that a crash cut off from what was at the address before.
//!
//! An item:
//!
//! | Octets | Field |
//! |---|---|
//! | 0 | the item's type, u8: 1 object, 2 record, 3 counter |
//! | 1 | a record's kind, u8 ([`record`](super::record)); zero in the others |
//! | 2–3 | the length in octets of the object's ID, the record's value or the counter's row, u16 |
//! | 4– | object: the ID, 32 octets |
//! | | record: the attribute, u32, with [`WORKING`](super::key::WORKING); the offset, u64; the value |
//! | | counter: an authority's UUID, 16 octets, and its mark, u64 |
//!
//! A record is of the object of the last object item before it, in the same
//! block. A transaction ([`Transaction`]) is one of:
//!
//! - a commit of 1 to 16 objects, in at most 16 blocks. Each object has an
//!   object item and all of its working records, its header first, which has
//!   the flag [`COMMITTED`]. Its pages are below its size. A block that goes
//!   on with an object repeats the object item. IDs, and an object's keys,
//!   strictly ascend.
//! - one counter, in a block of its own.

use aspis_object_id::{ObjectId, Uuid};

use super::{
    EditError, Refusal, Volume, is_data_address,
    key::{Key, Part, is_authority},
    octets::{array, is_zero, part, put, u8_at, u16_at, u32_at, u64_at},
    record::{COMMITTED, Value},
};
use crate::{
    BLOCK_SIZE, Error, KEY_LEN,
    seal::{self, Seal, Sealer, numbers::Source},
};

/// The most blocks a log has.
pub const MAX_LOG_BLOCKS: u64 = 64;
/// The most blocks a transaction takes.
pub const MAX_TRANSACTION_BLOCKS: usize = 16;
/// The most objects one commit names.
pub const MAX_SET: usize = 16;
/// The octets of items a log block has room for.
pub const PAYLOAD: usize = AT_SEAL - HEADER_LEN;
/// The octets an object item takes.
pub const OBJECT_LEN: usize = ITEM_HEADER_LEN + ObjectId::LEN;
/// What a record item takes besides its value, in octets.
pub const RECORD_HEADER_LEN: usize = ITEM_HEADER_LEN + 12;
/// The octets a counter item takes.
pub const COUNTER_LEN: usize = ITEM_HEADER_LEN + Uuid::LEN + 8;

const HEADER_LEN: usize = 64;
const ITEM_HEADER_LEN: usize = 4;
/// What begins a log block's associated data.
const LOG_DOMAIN: &[u8; 16] = b"aspis-store-log1";
/// What begins that of the zeros at a new log's head.
const WIPE_DOMAIN: &[u8; 16] = b"aspis-store-wipe";
const FIRST: u8 = 1;
const LAST: u8 = 2;
const ITEM_OBJECT: u8 = 1;
const ITEM_RECORD: u8 = 2;
const ITEM_COUNTER: u8 = 3;

/// Where the encrypted octets start, after the claim. They end at
/// [`AT_SEAL`].
const AT_FLAGS: usize = 16;
const AT_COUNT: usize = 18;
const AT_USED: usize = 20;
const AT_ZERO: usize = 22;
const AT_BASE: usize = 24;
const AT_INDEX: usize = 32;
const AT_ADDRESS: usize = 40;
const AT_NEXT: usize = 48;
const AT_ZEROS: usize = 56;
const AT_SEAL: usize = BLOCK_SIZE - Seal::LEN;

/// Where the next block of a log goes, and what it follows.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Position {
    /// The generation of the root record the log starts from.
    pub base: u64,
    /// The block's address.
    pub address: u64,
    /// The block's index.
    pub index: u64,
    /// The chain's value before it.
    pub chain: [u8; Seal::LEN],
}

/// What a log block says.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Item<'a> {
    /// A record of an object's working version. The key names the object.
    Record(Key, Value<'a>),
    /// An authority's counter has a new mark.
    Counter(Uuid, u64),
}

/// One item, as it is in the block.
#[derive(Clone, Copy)]
enum Raw<'a> {
    Object(ObjectId),
    Record(u32, u64, u8, &'a [u8]),
    Counter(Uuid, u64),
}

/// A log block, to read.
#[derive(Clone, Copy)]
pub struct LogRef<'a>(&'a [u8; BLOCK_SIZE]);

impl<'a> LogRef<'a> {
    /// The log block in `block`, which was opened and checked before.
    pub const fn new(block: &'a [u8; BLOCK_SIZE]) -> Self {
        Self(block)
    }

    /// Whether a block claims that it belongs at `position`. If it doesn't
    /// open, it is then one that a crash tore, or one that was damaged
    /// since, and not what was there before the log.
    pub fn claims(block: &[u8; BLOCK_SIZE], key: &[u8; KEY_LEN], position: &Position) -> bool {
        array(block, 0) == claim(key, position)
    }

    /// Opens `block` in place, if it is the log block that belongs at
    /// `position` in `volume`, and checks every octet of it.
    ///
    /// `Checksum` if it isn't, and then nothing in it is open.
    pub fn open(
        block: &'a mut [u8; BLOCK_SIZE],
        key: &[u8; KEY_LEN],
        volume: &Volume,
        position: &Position,
    ) -> Result<Self, Refusal> {
        if !Self::claims(block, key, position) {
            return Err(Refusal::Checksum);
        }
        let seal = Seal::unmasked(key, position.address, &array(block, AT_SEAL));
        let bound = bound(&volume.uuid, position);
        let sealed = block.get_mut(AT_FLAGS..AT_SEAL).unwrap_or(&mut []);
        seal::open(key, &seal, position.address, &bound, sealed)?;
        Self::check(block, volume, position)
    }

    /// Checks that `octets`, which are open, are the log block that belongs
    /// at `position` in `volume`: all of [`open`](Self::open) but the claim
    /// and the seal. How it follows the block before it is
    /// [`Transaction`]'s to check.
    pub fn check(octets: &'a [u8], volume: &Volume, position: &Position) -> Result<Self, Refusal> {
        let block: &[u8; BLOCK_SIZE] = octets.try_into().map_err(|_| Refusal::Length)?;
        let log = Self(block);
        if u8_at(block, AT_FLAGS) & !(FIRST | LAST) != 0 {
            return Err(Refusal::Flags);
        }
        let zeros = [
            (AT_FLAGS + 1, AT_COUNT),
            (AT_ZERO, AT_BASE),
            (AT_ZEROS, HEADER_LEN),
        ];
        if !zeros.iter().all(|&(from, to)| is_zero(block, from, to)) {
            return Err(Refusal::Reserved);
        }
        if u64_at(block, AT_ADDRESS) != position.address {
            return Err(Refusal::Address);
        }
        if log.base() != position.base {
            return Err(Refusal::Generation);
        }
        if log.index() != position.index || log.index() >= MAX_LOG_BLOCKS {
            return Err(Refusal::Log);
        }
        let next = log.next_address();
        if !is_data_address(next) || next >= volume.blocks || next == position.address {
            return Err(Refusal::Pointer);
        }
        log.check_items(volume)?;
        Ok(log)
    }

    fn check_items(&self, volume: &Volume) -> Result<(), Refusal> {
        let (count, used) = (self.count(), self.used());
        if count == 0 || used > PAYLOAD {
            return Err(Refusal::Count);
        }
        // A page is born in the generation after the base, or before.
        let youngest = self.base().saturating_add(1);
        let mut at = 0;
        let mut object: Option<ObjectId> = None;
        let mut before: Option<Key> = None;
        for index in 0..count {
            let (raw, len) = self.item_at(at)?;
            at += len;
            match raw {
                Raw::Object(id) => {
                    // An object without records, or not after the last one.
                    if object.is_some_and(|o| before.is_none_or(|k| k.object != o) || o >= id) {
                        return Err(Refusal::Order);
                    }
                    object = Some(id);
                }
                Raw::Record(attribute, offset, kind, octets) => {
                    let object = object.ok_or(Refusal::Transaction)?;
                    let key = Key {
                        object,
                        attribute,
                        offset,
                    };
                    let value = Value::decode(&key, kind, octets, youngest)?;
                    if !key.is_working() {
                        return Err(Refusal::Key);
                    }
                    if before.is_some_and(|b| b >= key) {
                        return Err(Refusal::Order);
                    }
                    if let Value::Page(p) = value {
                        p.check_volume(volume)?;
                    }
                    before = Some(key);
                }
                Raw::Counter(authority, _) => {
                    if !is_authority(&authority) {
                        return Err(Refusal::Counter);
                    }
                    if index != 0 || count != 1 || !(self.is_first() && self.is_last()) {
                        return Err(Refusal::Transaction);
                    }
                }
            }
        }
        if at != used {
            return Err(Refusal::Count);
        }
        // The last object has records too.
        if object != before.map(|k| k.object) {
            return Err(Refusal::Order);
        }
        if !is_zero(self.0, HEADER_LEN + used, AT_SEAL) {
            return Err(Refusal::Reserved);
        }
        Ok(())
    }

    /// The item at `at` octets of the items, and its length.
    fn item_at(&self, at: usize) -> Result<(Raw<'a>, usize), Refusal> {
        let end = HEADER_LEN + self.used().min(PAYLOAD);
        let at = HEADER_LEN + at;
        let body = at + ITEM_HEADER_LEN;
        if body > end {
            return Err(Refusal::Count);
        }
        let len = usize::from(u16_at(self.0, at + 2));
        let detail = u8_at(self.0, at + 1);
        let fixed = |want: usize| {
            if len != want {
                Err(Refusal::Value)
            } else if body + len > end {
                Err(Refusal::Count)
            } else if detail != 0 {
                Err(Refusal::Reserved)
            } else {
                Ok(())
            }
        };
        match u8_at(self.0, at) {
            ITEM_OBJECT => {
                fixed(ObjectId::LEN)?;
                let id = ObjectId::from_octets(array(self.0, body));
                Ok((Raw::Object(id), OBJECT_LEN))
            }
            ITEM_RECORD => {
                let value = at + RECORD_HEADER_LEN;
                if value + len > end {
                    return Err(Refusal::Count);
                }
                let raw = Raw::Record(
                    u32_at(self.0, body),
                    u64_at(self.0, body + 4),
                    detail,
                    part(self.0, value, value + len),
                );
                Ok((raw, RECORD_HEADER_LEN + len))
            }
            ITEM_COUNTER => {
                fixed(COUNTER_LEN - ITEM_HEADER_LEN)?;
                let authority = Uuid::from_octets(array(self.0, body));
                let mark = u64_at(self.0, body + Uuid::LEN);
                Ok((Raw::Counter(authority, mark), COUNTER_LEN))
            }
            _ => Err(Refusal::Kind),
        }
    }

    fn count(&self) -> usize {
        u16_at(self.0, AT_COUNT).into()
    }

    fn used(&self) -> usize {
        u16_at(self.0, AT_USED).into()
    }

    /// The generation of the root record the log starts from.
    pub fn base(&self) -> u64 {
        u64_at(self.0, AT_BASE)
    }

    /// The block's index in its log.
    pub fn index(&self) -> u64 {
        u64_at(self.0, AT_INDEX)
    }

    /// Whether a transaction starts here.
    pub fn is_first(&self) -> bool {
        u8_at(self.0, AT_FLAGS) & FIRST != 0
    }

    /// Whether a transaction ends here.
    pub fn is_last(&self) -> bool {
        u8_at(self.0, AT_FLAGS) & LAST != 0
    }

    /// Where the next block goes.
    pub fn next_address(&self) -> u64 {
        u64_at(self.0, AT_NEXT)
    }

    fn chain(&self) -> [u8; Seal::LEN] {
        array(self.0, AT_SEAL)
    }

    /// Where the log goes on after this block.
    pub fn next(&self) -> Position {
        Position {
            base: self.base(),
            address: self.next_address(),
            index: self.index().saturating_add(1),
            chain: self.chain(),
        }
    }

    /// What the block says, in order.
    pub fn items(&self) -> impl Iterator<Item = Item<'a>> + use<'a> {
        let log = *self;
        let youngest = self.base().saturating_add(1);
        let mut left = self.count();
        let mut at = 0;
        let mut object = None;
        core::iter::from_fn(move || {
            loop {
                left = left.checked_sub(1)?;
                let (raw, len) = log.item_at(at).ok()?;
                at += len;
                match raw {
                    Raw::Object(id) => object = Some(id),
                    Raw::Record(attribute, offset, kind, octets) => {
                        let key = Key {
                            object: object?,
                            attribute,
                            offset,
                        };
                        let value = Value::decode(&key, kind, octets, youngest).ok()?;
                        return Some(Item::Record(key, value));
                    }
                    Raw::Counter(authority, mark) => {
                        return Some(Item::Counter(authority, mark));
                    }
                }
            }
        })
    }
}

fn claim(key: &[u8; KEY_LEN], position: &Position) -> [u8; 16] {
    seal::claim(key, position.address, position.base, position.index)
}

/// What is bound to the block at `position`.
fn bound(volume: &Uuid, position: &Position) -> [u8; 88] {
    let place = [position.address, position.base, position.index].map(u64::to_be_bytes);
    let parts = [&volume.octets()[..], &position.chain, place.as_flattened()];
    seal::bound(LOG_DOMAIN, &parts)
}

/// Seals the block that a [`LogWriter`] finished for `position`, in place,
/// and gives the position of the next one.
pub(crate) fn seal<S: Source>(
    sealer: &mut Sealer<'_, S>,
    volume: &Uuid,
    position: &Position,
    block: &mut [u8; BLOCK_SIZE],
) -> Result<Position, Error> {
    put(block, 0, &claim(sealer.key, position));
    let next = LogRef(block).next();
    let bound = bound(volume, position);
    let open = block.get_mut(AT_FLAGS..AT_SEAL).unwrap_or(&mut []);
    let seal = sealer.seal(position.address, &bound, open)?;
    let chain = seal.masked(sealer.key, position.address);
    put(block, AT_SEAL, &chain);
    Ok(Position { chain, ..next })
}

/// Fills a block with what the head of a new log gets where a block of an
/// earlier log may be: zeros, encrypted, which no claim fits and nobody
/// opens. So the disk doesn't show that they are zeros.
pub(crate) fn seal_wiped<S: Source>(
    sealer: &mut Sealer<'_, S>,
    volume: &Uuid,
    address: u64,
    block: &mut [u8; BLOCK_SIZE],
) -> Result<(), Error> {
    block.fill(0);
    let parts = [&volume.octets()[..], &address.to_be_bytes()];
    let bound: [u8; 40] = seal::bound(WIPE_DOMAIN, &parts);
    let open = block.get_mut(..AT_SEAL).unwrap_or(&mut []);
    let seal = sealer.seal(address, &bound, open)?;
    put(block, AT_SEAL, &seal.masked(sealer.key, address));
    Ok(())
}

/// Opens what [`seal_wiped`] made.
#[cfg(feature = "testing")]
pub fn open_wiped(
    block: &mut [u8; BLOCK_SIZE],
    key: &[u8; KEY_LEN],
    volume: &Uuid,
    address: u64,
) -> Result<(), Refusal> {
    let seal = Seal::unmasked(key, address, &array(block, AT_SEAL));
    let parts = [&volume.octets()[..], &address.to_be_bytes()];
    let bound: [u8; 40] = seal::bound(WIPE_DOMAIN, &parts);
    let sealed = block.get_mut(..AT_SEAL).unwrap_or(&mut []);
    seal::open(key, &seal, address, &bound, sealed)
}

/// Checks that the blocks of a log, one after another, make a transaction.
///
/// It says nothing of what the transaction does. Its first use is before
/// anything of it is replayed.
#[derive(Clone, Copy, Debug, Default)]
pub struct Transaction {
    blocks: usize,
    objects: usize,
    last: Option<Key>,
    /// The pages that the last object has.
    pages: u64,
    ended: bool,
}

impl Transaction {
    /// A transaction of no blocks yet.
    pub const fn new() -> Self {
        Self {
            blocks: 0,
            objects: 0,
            last: None,
            pages: 0,
            ended: false,
        }
    }

    /// Adds the next block, which was checked, and says whether it is the
    /// last. After a refusal, the transaction is of no use.
    pub fn add(&mut self, block: &LogRef<'_>) -> Result<bool, Refusal> {
        if self.ended
            || block.is_first() != (self.blocks == 0)
            || self.blocks >= MAX_TRANSACTION_BLOCKS
        {
            return Err(Refusal::Transaction);
        }
        for item in block.items() {
            let Item::Record(key, value) = item else {
                continue;
            };
            if self.last.is_some_and(|last| last >= key) {
                return Err(Refusal::Order);
            }
            if self.last.is_none_or(|last| last.object != key.object) {
                self.objects += 1;
                if self.objects > MAX_SET || key.part() != Ok(Part::Header) {
                    return Err(Refusal::Transaction);
                }
            }
            if let Value::Header(header) = value {
                if header.flags & COMMITTED == 0 {
                    return Err(Refusal::Flags);
                }
                self.pages = header.size.div_ceil(BLOCK_SIZE as u64);
            }
            if matches!(key.part(), Ok(Part::Page(n)) if n >= self.pages) {
                return Err(Refusal::Key);
            }
            self.last = Some(key);
        }
        self.blocks += 1;
        self.ended = block.is_last();
        Ok(self.ended)
    }
}

/// How many blocks the records of a commit take, by the rules that
/// [`LogWriter::record`] fills blocks with.
#[derive(Clone, Copy, Debug, Default)]
pub struct LogSize {
    blocks: usize,
    used: usize,
    object: Option<ObjectId>,
}

impl LogSize {
    /// No record yet.
    pub const fn new() -> Self {
        Self {
            blocks: 0,
            used: 0,
            object: None,
        }
    }

    /// Adds the next record: one of `object`, with a value of `len` octets.
    pub fn add(&mut self, object: ObjectId, len: usize) {
        let len = RECORD_HEADER_LEN + len;
        let new = self.object != Some(object);
        let more = if new { OBJECT_LEN + len } else { len };
        if self.blocks == 0 || self.used + more > PAYLOAD {
            self.blocks += 1;
            self.used = OBJECT_LEN + len;
        } else {
            self.used += more;
        }
        self.object = Some(object);
    }

    /// The blocks that the records so far take.
    pub const fn blocks(&self) -> usize {
        self.blocks
    }
}

/// Writes one log block.
///
/// It keeps the rules within a block. The caller keeps the ones between
/// the blocks of a transaction.
pub struct LogWriter<'a> {
    block: &'a mut [u8; BLOCK_SIZE],
    base: u64,
    position: Position,
    first: bool,
    count: usize,
    used: usize,
    last: Option<Key>,
    counter: bool,
}

impl<'a> LogWriter<'a> {
    /// Starts the block that goes at `position`. `first` says whether a
    /// transaction starts with it.
    pub fn new(block: &'a mut [u8; BLOCK_SIZE], position: &Position, first: bool) -> Self {
        block.fill(0);
        put(block, AT_ADDRESS, &position.address.to_be_bytes());
        put(block, AT_BASE, &position.base.to_be_bytes());
        put(block, AT_INDEX, &position.index.to_be_bytes());
        Self {
            block,
            base: position.base,
            position: *position,
            first,
            count: 0,
            used: 0,
            last: None,
            counter: false,
        }
    }

    /// Adds an item: its type, its detail, its length field, and then
    /// `parts`, which the caller made sure there is room for.
    fn item(&mut self, kind: u8, detail: u8, len: usize) -> usize {
        // Every length is at most MAX_ATTRIBUTE.
        let [high, low] = (len as u16).to_be_bytes();
        let at = HEADER_LEN + self.used;
        put(self.block, at, &[kind, detail, high, low]);
        self.count += 1;
        at + ITEM_HEADER_LEN
    }

    /// Adds a working record, with an object item before it if the block's
    /// last record is of another object. `NoRoom` if both don't fit, and
    /// then the record goes in the transaction's next block.
    pub fn record(&mut self, key: &Key, value: &Value<'_>) -> Result<(), EditError> {
        let ordered = self.last.is_none_or(|last| last < *key);
        if self.counter
            || !ordered
            || !key.is_working()
            || value.check(key, self.base.saturating_add(1)).is_err()
        {
            return Err(EditError::Misuse);
        }
        let new = self.last.is_none_or(|last| last.object != key.object);
        let len = RECORD_HEADER_LEN + value.octets_len();
        let object = if new { OBJECT_LEN } else { 0 };
        if self.used + object + len > PAYLOAD {
            return Err(EditError::NoRoom);
        }
        if new {
            let at = self.item(ITEM_OBJECT, 0, ObjectId::LEN);
            put(self.block, at, key.object.as_octets());
            self.used += OBJECT_LEN;
        }
        let at = self.item(ITEM_RECORD, value.kind(), value.octets_len());
        put(self.block, at, &key.attribute.to_be_bytes());
        put(self.block, at + 4, &key.offset.to_be_bytes());
        value.write(self.block, at + 12);
        self.used += len;
        self.last = Some(*key);
        Ok(())
    }

    /// Adds a counter's new mark, which has the block to itself.
    pub fn counter(&mut self, authority: &Uuid, mark: u64) -> Result<(), EditError> {
        if self.count != 0 || !self.first || !is_authority(authority) {
            return Err(EditError::Misuse);
        }
        let at = self.item(ITEM_COUNTER, 0, COUNTER_LEN - ITEM_HEADER_LEN);
        put(self.block, at, authority.as_octets());
        put(self.block, at + Uuid::LEN, &mark.to_be_bytes());
        self.used += COUNTER_LEN;
        self.counter = true;
        Ok(())
    }

    /// Ends the block, which then has to be sealed. The next one goes to
    /// `next`, and `last` says whether the transaction ends with this one.
    pub fn finish(self, next: u64, last: bool) -> Result<(), EditError> {
        if self.count == 0
            || (self.counter && !last)
            || self.position.index >= MAX_LOG_BLOCKS
            || !is_data_address(next)
            || next == self.position.address
        {
            return Err(EditError::Misuse);
        }
        let flags = if self.first { FIRST } else { 0 } | if last { LAST } else { 0 };
        put(self.block, AT_FLAGS, &[flags]);
        // Both are at most PAYLOAD.
        put(self.block, AT_COUNT, &(self.count as u16).to_be_bytes());
        put(self.block, AT_USED, &(self.used as u16).to_be_bytes());
        put(self.block, AT_NEXT, &next.to_be_bytes());
        Ok(())
    }
}
