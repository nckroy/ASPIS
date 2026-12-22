// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Capability descriptors: what stands for a capability between two nodes
//! (ADR 0066, rule 4; docs/design/call-language.md, "Translation between
//! nodes"). A capability itself never leaves its node.
//!
//! A descriptor is 24 octets:
//!
//! | Octet | Field |
//! |---:|---|
//! | 0 | kind |
//! | 1 | rights: read 1, write 2, grant 4, grant-reply 8 |
//! | 2 | six reserved octets, 0 |
//! | 8 | export ID |
//! | 16 | the memory object's size, 0 for the other kinds |

use idl_rt::{
    cap::Rights,
    wire::{EncodeError, Reader, Writer},
};

use crate::{Error, field};

/// The most capabilities of one message (ADR 0066, rule 3).
pub const MAX_CAPS: usize = aspis_call::MAX_CAPS as usize;

const SENDER: u8 = 1;
const RECEIVER: u8 = 2;
const MEMORY: u8 = 3;

/// The four rights there are.
const ALL_RIGHTS: Rights = Rights(0x0F);

/// One capability in a message between nodes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CapDesc {
    /// A session or endpoint that the sender of the message serves or has
    /// from its own node. The rights are those that go with it, never read,
    /// with which the peer could receive on it.
    Sender { export: u64, rights: Rights },
    /// One that the receiver of the message exported before, and that comes
    /// back to it. Whether it did, and with which rights, is for it to check.
    Receiver { export: u64, rights: Rights },
    /// An immutable memory object, which the peer may only read.
    Memory { export: u64, size: u64 },
}

impl CapDesc {
    /// A descriptor's length.
    pub const LEN: usize = 24;

    /// The number that the exporter gave it.
    pub fn export(&self) -> u64 {
        match *self {
            CapDesc::Sender { export, .. }
            | CapDesc::Receiver { export, .. }
            | CapDesc::Memory { export, .. } => export,
        }
    }

    pub fn rights(&self) -> Rights {
        match *self {
            CapDesc::Sender { rights, .. } | CapDesc::Receiver { rights, .. } => rights,
            CapDesc::Memory { .. } => Rights::READ,
        }
    }

    /// Decodes one whole descriptor.
    pub fn decode(octets: &[u8]) -> Result<CapDesc, Error> {
        let mut r = Reader::new(octets);
        let d = CapDesc::read(&mut r)?;
        crate::end(&r)?;
        Ok(d)
    }

    pub(crate) fn read(r: &mut Reader<'_>) -> Result<CapDesc, Error> {
        let kind = field(r.u8())?;
        let rights = Rights(field(r.u8())?);
        let reserved = field(r.take(6))?;
        let export = field(r.u64())?;
        let size = field(r.u64())?;
        if !matches!(kind, SENDER | RECEIVER | MEMORY) {
            return Err(Error::CapKind);
        }
        if !ALL_RIGHTS.contains(rights) {
            return Err(Error::CapRights);
        }
        if reserved != [0; 6] {
            return Err(Error::CapReserved);
        }
        let d = match kind {
            MEMORY if rights == Rights::READ => return Ok(CapDesc::Memory { export, size }),
            MEMORY => return Err(Error::CapRights),
            RECEIVER => CapDesc::Receiver { export, rights },
            _ if rights.contains(Rights::READ) => return Err(Error::CapRights),
            _ => CapDesc::Sender { export, rights },
        };
        if size != 0 {
            return Err(Error::CapSize);
        }
        Ok(d)
    }

    /// Writes the descriptor. Rights that it can't have are
    /// [`EncodeError::Bounds`].
    pub fn encode(&self, w: &mut Writer<'_>) -> Result<(), EncodeError> {
        let rights = self.rights();
        let (kind, wrong, size) = match *self {
            CapDesc::Sender { .. } => (SENDER, rights.contains(Rights::READ), 0),
            CapDesc::Receiver { .. } => (RECEIVER, false, 0),
            CapDesc::Memory { size, .. } => (MEMORY, false, size),
        };
        if wrong || !ALL_RIGHTS.contains(rights) {
            return Err(EncodeError::Bounds);
        }
        w.put(&[kind, rights.bits(), 0, 0, 0, 0, 0, 0])?;
        w.u64(self.export())?;
        w.u64(size)
    }
}

/// A message's descriptors, at most [`MAX_CAPS`], in the order in which its
/// body names them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Caps([Option<CapDesc>; MAX_CAPS]);

impl Caps {
    /// No capability.
    pub const NONE: Caps = Caps([None; MAX_CAPS]);

    /// These descriptors, or None if they are too many.
    pub fn new(descriptors: &[CapDesc]) -> Option<Caps> {
        let mut caps = Caps::NONE;
        for &d in descriptors {
            caps.push(d)?;
        }
        Some(caps)
    }

    /// Adds one at the end. None if there is no room.
    pub fn push(&mut self, d: CapDesc) -> Option<()> {
        *self.0.iter_mut().find(|p| p.is_none())? = Some(d);
        Some(())
    }

    /// How many there are.
    pub fn count(&self) -> u8 {
        // At most `MAX_CAPS`, so nothing is lost.
        self.iter().count() as u8
    }

    pub fn is_empty(&self) -> bool {
        self.count() == 0
    }

    pub fn iter(&self) -> impl Iterator<Item = CapDesc> + '_ {
        self.0.iter().flatten().copied()
    }

    /// The octets that they take.
    pub fn octets(&self) -> usize {
        usize::from(self.count()) * CapDesc::LEN
    }
}
