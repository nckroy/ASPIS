// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! One connection, and what the engine knows of it.

use alloc::{boxed::Box, sync::Arc, vec::Vec};
use core::net::SocketAddr;

use aspis_crypto::composite::PREHASH_LEN;
use aspis_net::locator::Location;
use aspis_object_id::ObjectId;
use aspis_quic::quinn_proto::{Connection, StreamId};
use aspis_time::Now;
use aspis_x509::path::{Listings, NeedsTree};
use aspis_x509::{Certificate, SerialNumber, UnixTime};

use super::Why;
use super::first::Three;
use super::limits::{HANDSHAKE, SECOND, SILENCE};
use super::strangers::Coming;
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
    /// A node's first call ([`super::Peers::dial_first`]), after its
    /// handshake. It is no peer, and there is no hello.
    First,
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

/// Which of a node's certificates was shown on a connection. **The greater one
/// is the later:** by its first date, then its last, then its serial number.
/// Two nodes that both know a certificate compare it in the same way.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Shown {
    first: UnixTime,
    last: UnixTime,
    serial: SerialNumber,
}

impl Shown {
    pub(super) fn of(certificate: &Certificate) -> Shown {
        let dates = certificate.validity();
        Shown {
            first: dates.not_before(),
            last: dates.not_after(),
            serial: *certificate.serial(),
        }
    }
}

/// Who this node was on a connection, and with which certificate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Own {
    pub(super) id: ObjectId,
    pub(super) shows: Shown,
}

/// What is asked for a connection.
pub(super) enum Want {
    Signature([u8; PREHASH_LEN]),
    /// The date, for the peer's certificates.
    Date(Arc<[Vec<u8>]>),
    /// The tree, when the certificates end, and which one is the peer's own.
    Tree(Box<NeedsTree>, Ends, Shown),
    /// The tree once more, for a peer that it has let in.
    TreeAgain,
    /// And the date.
    DateAgain,
}

/// When the first of a peer's certificates ends, or the root's.
#[derive(Clone, Copy)]
pub(super) struct Ends {
    /// The last second in which all are valid.
    pub(super) last: UnixTime,
    /// The first count at which one has ended, by the date as it was.
    pub(super) at: u64,
    /// The news of the date that this is from.
    pub(super) news: u64,
}

impl Ends {
    /// By this date, which was asked for after this news.
    pub(super) fn new(last: UnixTime, date: Now, news: u64) -> Ends {
        // The first moment after the last second.
        let left = last.seconds().saturating_add(1);
        let left = left.saturating_sub(date.time.seconds());
        let left = u64::try_from(left).unwrap_or(0).saturating_mul(SECOND);
        let left = left.saturating_sub(date.time.nanos().into());
        Ends {
            last,
            at: date.at.saturating_add(left),
            news,
        }
    }
}

/// A question, from when it came up to when it is answered.
pub(super) struct Pending {
    pub(super) want: Want,
    /// The TLS session's name for it.
    pub(super) tls: [u8; 32],
    /// The number under which it was handed out, unless it waits to be.
    pub(super) number: Option<u64>,
    /// The engine's count of news about its subject when it was handed out.
    /// So news that comes later is asked about again.
    pub(super) news: u64,
    /// It isn't handed out before this.
    pub(super) from: u64,
    /// It has to be answered before this.
    pub(super) until: u64,
}

/// A verdict on a peer, which has to be renewed.
pub(super) struct Verdict {
    pub(super) listings: Listings,
    pub(super) ends: Ends,
    /// The tree's answer stands until this.
    pub(super) until: u64,
    /// When the tree and the date are asked again if nothing changes.
    pub(super) again: u64,
    /// The news of the tree that the answer is from.
    pub(super) news: u64,
    /// When each was last asked again: the tree, and the date.
    pub(super) asked: [Option<u64>; 2],
}

pub(super) struct Link {
    pub(super) id: LinkId,
    pub(super) quic: Connection,
    pub(super) stage: Stage,
    /// Whether this node opened it.
    pub(super) dialed: bool,
    /// It is for a node's first call, whose client nobody knows.
    pub(super) first: bool,
    /// What the server of this node's first call has shown.
    pub(super) three: Option<Three>,
    /// Who this node was when it began, which is what the peer has seen.
    /// [`super::Peers::set_credentials`] may change that later.
    /// None if it showed nothing, at its first call.
    pub(super) own: Option<Own>,
    /// The peer's certificate, once the verdict is there.
    pub(super) shown: Option<Shown>,
    /// Whose place among the handshakes it has, if another node began it.
    pub(super) place: Option<Coming>,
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
    /// The tree and the date, asked again.
    pub(super) again: [Option<Pending>; 2],
    /// This end's hello, once it was said.
    pub(super) said: Option<StreamId>,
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
    /// `node` is whom this node dialed, if that is known.
    pub(super) fn new(
        id: LinkId,
        quic: Connection,
        own: Option<Own>,
        dialed: bool,
        node: Option<ObjectId>,
        now: u64,
    ) -> Link {
        Link {
            id,
            quic,
            stage: Stage::Handshake,
            dialed,
            first: false,
            three: None,
            own,
            shown: None,
            place: None,
            node,
            until: now.saturating_add(HANDSHAKE),
            since: now,
            entered: now,
            asked: None,
            heard: now,
            verdict: None,
            again: [None, None],
            said: None,
            proved: None,
            hello: None,
            octets: Vec::new(),
            heads: Vec::new(),
            dialed_to: None,
            why: None,
            pinged: now,
        }
    }

    /// Which certificates both ends have shown: that of the node with the
    /// lower ID first. So both ends compare two connections in the same way.
    pub(super) fn certificates(&self, node: ObjectId) -> [Option<(ObjectId, Option<Shown>)>; 2] {
        let own = self.own.map(|o| (o.id, Some(o.shows)));
        let mut both = [own, Some((node, self.shown))];
        both.sort_unstable();
        both
    }

    /// Whether the peer has all of this end's hello, so that it has confirmed
    /// the connection too.
    pub(super) fn is_heard(&mut self) -> bool {
        let quic = &mut self.quic;
        // quinn forgets a stream when all of it is acknowledged.
        self.said
            .is_some_and(|id| quic.send_stream(id).stopped().is_err())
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
