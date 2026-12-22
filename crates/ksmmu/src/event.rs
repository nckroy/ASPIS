// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The event queue's records: a transaction the SMMU refused, and why (Arm
//! IHI 0070 H.a, 7.3; K88). Each is 32 octets, four 64-bit words.

/// A record's size in octets.
pub const BYTES: u64 = 32;
/// A record's size in words.
pub const WORDS: usize = 4;

/// What went wrong: the event number, bits 7:0.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// `F_UUT`: a transaction of a type the SMMU doesn't support.
    UnsupportedTransaction,
    /// `C_BAD_STREAMID`: a stream past the stream table.
    BadStreamId,
    /// `F_STE_FETCH`: reading the stream table aborted.
    StreamEntryFetch,
    /// `C_BAD_STE`: the stream has no valid entry, so no device capability
    /// has set it up.
    BadStreamEntry,
    /// `F_BAD_ATS_TREQ`: a request for a translation, which no stream may
    /// make.
    TranslationRequest,
    /// `F_STREAM_DISABLED`.
    StreamDisabled,
    /// `F_TRANSL_FORBIDDEN`: a request that says its address is already
    /// translated, which no stream may make.
    AlreadyTranslated,
    /// `C_BAD_SUBSTREAMID`: a request with a PASID, which no stream has.
    BadSubstreamId,
    /// `F_CD_FETCH`: reading the context descriptor aborted.
    ContextFetch,
    /// `C_BAD_CD`: the context descriptor isn't valid.
    BadContext,
    /// `F_WALK_EABT`: reading a translation table aborted.
    WalkAbort,
    /// `F_TRANSLATION`: nothing is mapped at the address.
    Translation,
    /// `F_ADDR_SIZE`: a table gives an address too large.
    AddressSize,
    /// `F_ACCESS`: an entry's access flag is clear.
    AccessFlag,
    /// `F_PERMISSION`: a write to memory mapped read-only.
    Permission,
    /// `F_TLB_CONFLICT`.
    TlbConflict,
    /// `F_CFG_CONFLICT`.
    ConfigurationConflict,
    /// `E_PAGE_REQUEST`: a hint that a device will use some pages soon.
    PageRequest,
    /// Any other number: 0xe0 to 0xef are the implementation's own, and the
    /// rest are reserved or for features the kernel doesn't use. None is
    /// fatal (7.3).
    Other(u8),
}

impl Kind {
    pub const fn from_number(n: u8) -> Kind {
        match n {
            0x01 => Kind::UnsupportedTransaction,
            0x02 => Kind::BadStreamId,
            0x03 => Kind::StreamEntryFetch,
            0x04 => Kind::BadStreamEntry,
            0x05 => Kind::TranslationRequest,
            0x06 => Kind::StreamDisabled,
            0x07 => Kind::AlreadyTranslated,
            0x08 => Kind::BadSubstreamId,
            0x09 => Kind::ContextFetch,
            0x0a => Kind::BadContext,
            0x0b => Kind::WalkAbort,
            0x10 => Kind::Translation,
            0x11 => Kind::AddressSize,
            0x12 => Kind::AccessFlag,
            0x13 => Kind::Permission,
            0x20 => Kind::TlbConflict,
            0x21 => Kind::ConfigurationConflict,
            0x24 => Kind::PageRequest,
            other => Kind::Other(other),
        }
    }

    /// The event number, the inverse of [`from_number`](Self::from_number).
    pub const fn number(self) -> u8 {
        match self {
            Kind::UnsupportedTransaction => 0x01,
            Kind::BadStreamId => 0x02,
            Kind::StreamEntryFetch => 0x03,
            Kind::BadStreamEntry => 0x04,
            Kind::TranslationRequest => 0x05,
            Kind::StreamDisabled => 0x06,
            Kind::AlreadyTranslated => 0x07,
            Kind::BadSubstreamId => 0x08,
            Kind::ContextFetch => 0x09,
            Kind::BadContext => 0x0a,
            Kind::WalkAbort => 0x0b,
            Kind::Translation => 0x10,
            Kind::AddressSize => 0x11,
            Kind::AccessFlag => 0x12,
            Kind::Permission => 0x13,
            Kind::TlbConflict => 0x20,
            Kind::ConfigurationConflict => 0x21,
            Kind::PageRequest => 0x24,
            Kind::Other(n) => n,
        }
    }

    /// Whether the record holds `InputAddr`, the address the device used,
    /// and `RnW`, whether it read or wrote.
    const fn has_access(self) -> bool {
        matches!(
            self,
            Kind::UnsupportedTransaction
                | Kind::AlreadyTranslated
                | Kind::WalkAbort
                | Kind::Translation
                | Kind::AddressSize
                | Kind::AccessFlag
                | Kind::Permission
                | Kind::TlbConflict
        )
    }

    /// Whether the record holds `InputAddr[63:12]` only, and no `RnW`.
    const fn has_page(self) -> bool {
        matches!(self, Kind::TranslationRequest | Kind::PageRequest)
    }
}

/// A record, decoded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Event {
    pub kind: Kind,
    /// `StreamID`, bits 63:32: which stream it was.
    pub sid: u32,
    /// Whether the device was writing, where the record says: `RnW`, bit
    /// 99, is 0 for a write.
    pub write: Option<bool>,
    /// The address the device used, bits 191:128, where the record holds
    /// it.
    pub address: Option<u64>,
}

impl Event {
    pub const fn decode(w: [u64; WORDS]) -> Event {
        let kind = Kind::from_number(w[0] as u8);
        let access = kind.has_access();
        Event {
            kind,
            sid: (w[0] >> 32) as u32,
            write: if access {
                Some(w[1] & 1 << 35 == 0)
            } else {
                None
            },
            address: if access {
                Some(w[2])
            } else if kind.has_page() {
                Some(w[2] & !0xfff)
            } else {
                None
            },
        }
    }
}
