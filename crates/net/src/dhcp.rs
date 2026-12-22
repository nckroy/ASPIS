// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! DHCPv6 (RFC 9915): an address and name servers from a server on the
//! network, where its routers say that there is one.
//!
//! [`message`] reads a server's answers and writes what we ask. The client
//! that uses it isn't built yet.
//!
//! **Nobody can check who a server is.** So an answer only counts while a
//! question of ours is open, and nothing in it can cost more than one look
//! at each of its options.

pub mod message;

use crate::drops::reasons;

reasons! {
    /// Why a server's message is ignored. The reader's checks run in this
    /// order, and the first that fails gives the reason. A cut option and
    /// one too many are found on the same way through the message, so of
    /// those two the first in the message counts.
    pub enum Ignored;
    /// How many messages were ignored, for each reason. A count stops at
    /// its highest value.
    pub struct IgnoredCounters;

    /// No question is open, or this is another kind of message, or another
    /// question's answer, or longer than a frame can hold.
    Unexpected => "dhcp-unexpected",
    /// An option that runs past the end of what it is in.
    OptionCut => "dhcp-option-cut",
    /// More than [`OPTIONS_MAX`](message::OPTIONS_MAX) options.
    OptionCount => "dhcp-option-count",
    /// It doesn't say which server it is from.
    ServerMissing => "dhcp-server-missing",
    /// It names two servers, or one twice.
    ServerTwice => "dhcp-server-twice",
    /// A server's identifier of a length that none has.
    ServerLength => "dhcp-server-length",
    /// It doesn't say whom it is for.
    ClientMissing => "dhcp-client-missing",
    /// It names two clients, or one twice.
    ClientTwice => "dhcp-client-twice",
    /// It is for another client.
    ClientOther => "dhcp-client-other",
    /// It names a client, and our question named none.
    ClientUnasked => "dhcp-client-unasked",
    /// From another server than the one that we asked.
    ServerOther => "dhcp-server-other",
    // ---- The client's own reasons, for a message that was read ----
    /// Its status says no.
    Refused => "dhcp-refused",
    /// It has no address or name server that we can take.
    NothingUsable => "dhcp-nothing-usable",
}

impl Ignored {
    /// The names of the reasons that the reader gives,
    /// [`read`](message::read). The client gives the others.
    pub const READER_NAMES: &[&'static str] = Self::NAMES.split_at(Self::Refused as usize).0;
}
