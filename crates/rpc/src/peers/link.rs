// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! One connection, and what the engine knows of it.

use alloc::{boxed::Box, sync::Arc, vec::Vec};
use core::net::SocketAddr;

use aspis_crypto::composite::PREHASH_LEN;
use aspis_net::locator::Location;
use aspis_object_id::ObjectId;
use aspis_quic::quinn_proto::{Connection, StreamId};
use aspis_x509::path::{Listings, NeedsTree};

use super::Why;
use super::limits::{HANDSHAKE, SILENCE};
use crate::frame::{Front, HeadReader};

/// Names a connection for as long as the engine lives.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LinkId(pub(super) u64);

/// How far a connection is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stage {
    /// In its handshake. At the end that dialed, it lasts until the peer's
    /// hello has come, because only that says that the peer has its verdict.
    Handshake,
    /// This end was dialed, is connected, has said hello and waits for the
    /// peer's.
    Greeted,
    /// The peer's hello has come. Calls go on it.
    Confirmed,
    /// Confirmed, and the peer has another connection, which stays. No new
    /// call goes on this one.
    Leaving,
    /// Closed. Only its last datagrams are still to be sent.
    Over,
}

impl Stage {
    /// Whether the peer's hello has come and the connection is open.
    pub fn is_confirmed(self) -> bool {
        matches!(self, Stage::Confirmed | Stage::Leaving)
    }
}

/// What is asked for a connection.
pub(super) enum Want {
    Signature([u8; PREHASH_LEN]),
    /// The date, for the peer's certificates.
    Date(Arc<[Vec<u8>]>),
    /// The tree, and the first count at which a certificate has ended.
    Tree(Box<NeedsTree>, u64),
    /// The tree once more, for a peer that it has let in.
    Again,
}

/// A question, from when it came up to when it is answered.
pub(super) struct Pending {
    pub(super) want: Want,
    /// The TLS session's name for it.
    pub(super) tls: [u8; 32],
    /// The number under which it was handed out, unless it waits to be.
    pub(super) number: Option<u64>,
    /// It isn't handed out before this.
    pub(super) from: u64,
    /// It has to be answered before this.
    pub(super) until: u64,
}

/// A verdict on a peer, which has to be renewed.
pub(super) struct Verdict {
    pub(super) listings: Listings,
    /// The first count at which one of the certificates has ended.
    pub(super) ends: u64,
    /// The tree's answer stands until this.
    pub(super) until: u64,
    /// When the tree is asked again if nothing changes.
    pub(super) again: u64,
    /// The tree's count of changes that the answer is from.
    pub(super) changes: u64,
}

pub(super) struct Link {
    pub(super) id: LinkId,
    pub(super) quic: Connection,
    pub(super) stage: Stage,
    /// Whether this node opened it.
    pub(super) dialed: bool,
    /// Who the peer is: from the start who it has to be, if this node
    /// dialed, and otherwise once the verdict is there.
    pub(super) node: Option<ObjectId>,
    /// When the handshake must be over.
    pub(super) until: u64,
    /// When it was begun.
    pub(super) since: u64,
    /// The last moment at which `stage` changed.
    pub(super) entered: u64,
    /// What the handshake waits for.
    pub(super) asked: Option<Pending>,
    /// When the peer's last datagram came.
    pub(super) heard: u64,
    pub(super) verdict: Option<Verdict>,
    /// The tree, asked again.
    pub(super) again: Option<Pending>,
    /// Whether this end has said hello.
    pub(super) said: bool,
    /// Where the peer has proved itself.
    pub(super) proved: Option<SocketAddr>,
    /// The stream that the peer's hello comes on, and what has come of it.
    pub(super) hello: Option<StreamId>,
    pub(super) octets: Vec<u8>,
    /// The other streams in one direction whose frame isn't known yet.
    pub(super) heads: Vec<(StreamId, HeadReader)>,
    /// Where it was dialed.
    pub(super) dialed_to: Option<Location>,
    /// Why this end has refused the peer, while quinn takes that in.
    pub(super) why: Option<Why>,
    /// When something was last sent to keep it alive.
    pub(super) pinged: u64,
}

/// The longest hello: a request with every extension that fits, and 16
/// octets.
pub(super) const LONGEST_HELLO: usize = Front::MAX_LEN + 16;

impl Link {
    pub(super) fn new(
        id: LinkId,
        quic: Connection,
        dialed: bool,
        node: Option<ObjectId>,
        now: u64,
    ) -> Link {
        Link {
            id,
            quic,
            stage: Stage::Handshake,
            dialed,
            node,
            until: now.saturating_add(HANDSHAKE),
            since: now,
            entered: now,
            asked: None,
            heard: now,
            verdict: None,
            again: None,
            said: false,
            proved: None,
            hello: None,
            octets: Vec::new(),
            heads: Vec::new(),
            dialed_to: None,
            why: None,
            pinged: now,
        }
    }

    pub(super) fn enter(&mut self, stage: Stage, now: u64) {
        self.stage = stage;
        self.entered = now;
    }

    /// Datagrams of the peer's so far.
    pub(super) fn came(&self) -> u64 {
        self.quic.stats().udp_rx.datagrams
    }

    /// When a question that comes up now has to be answered. The peer has
    /// heard nothing since it last sent something, perhaps, and its idle
    /// timeout runs. So questions that follow each other in one silence
    /// share the time.
    pub(super) fn answer_by(&self) -> u64 {
        self.heard.saturating_add(SILENCE)
    }

    /// Whether nobody has checked that the peer is where its datagrams go.
    pub(super) fn is_unproved(&self) -> bool {
        self.proved != Some(self.quic.remote_address())
    }
}
