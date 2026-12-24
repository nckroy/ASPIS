// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A node's first call: the connection on which only the server shows
//! certificates (ADR 0095; C36).
//!
//! Its protocol has a name of its own in the handshake,
//! [`tls::ENROLL`](super::tls::ENROLL). A node that joins has no certificate
//! yet, and one that comes back has none that is in force. So the server
//! knows nothing about its client:
//!
//! - **It is no peer.** It says no hello, isn't written down in the locator,
//!   and takes none of the places of [`CONNECTIONS`]. It has the strangers'
//!   one place until it is over, also if its address is a known node's.
//! - [`crate::calls`] gives it one stream with one call, and closes
//!   everything else.
//!
//! The client dials an address, and no node. It needs no credentials. The
//! server shows its own certificate, the CA's and the root's. **All that the
//! engine checks is that the server has the first one's key.** Whoever asked
//! for the connection gets the three and judges them, and gives the request
//! afterwards.

use alloc::{sync::Arc, vec::Vec};

use aspis_net::locator::Location;
use aspis_x509::Certificate;

use super::link::Link;
use super::strangers::Coming;
use super::*;

/// The certificates that the server of a first call shows: its own, the
/// CA's and the root's, in DER.
pub type Three = Arc<[Vec<u8>]>;

/// A first call's connection, as [`crate::calls`] sees it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Road {
    pub(crate) link: LinkId,
    /// Whether this node opened it.
    pub(crate) dialed: bool,
    /// When its handshake was over at this end.
    pub(crate) since: u64,
}

impl<T: Tls> Peers<T> {
    /// Connects to whoever is at `to`, without showing a certificate. How it
    /// goes on comes as [`Event::First`]. None: there is no place among the
    /// handshakes that this node begins, or one is open already.
    pub fn dial_first(&mut self, turn: &mut Turn<'_>, to: Location) -> Option<LinkId> {
        self.tick.0.store(turn.now, Ordering::Relaxed);
        let of = |l: &&Link| l.dialed && l.first && l.stage != Stage::Over;
        if self.dialing().count() >= DIALED || self.links.values().any(|l| of(&l)) {
            return None;
        }
        let identity = self.tls.stranger();
        self.open(turn, &identity, None, to)
    }

    /// The handshakes that this node has begun. Its first call has a place
    /// among them until it is over.
    pub(super) fn dialing(&self) -> impl Iterator<Item = &Link> {
        let dialed = self.links.values().filter(|l| l.dialed);
        dialed.filter(|l| matches!(l.stage, Stage::Handshake | Stage::First))
    }

    /// What the server of this node's first call has shown, once it has
    /// proved that it has the key.
    pub fn shown(&self, link: LinkId) -> Option<Three> {
        let mut links = self.links.values();
        let link = links.find(|l| l.id == link && l.stage == Stage::First)?;
        link.three.clone()
    }

    /// The first calls whose handshakes are over.
    pub(crate) fn first_calls(&self) -> Vec<Road> {
        let open = self.links.values().filter(|l| l.stage == Stage::First);
        let roads = open.map(|l| Road {
            link: l.id,
            dialed: l.dialed,
            since: l.entered,
        });
        roads.collect()
    }

    /// Closes a first call's connection, with no error.
    pub fn end_first(&mut self, turn: &mut Turn<'_>, link: LinkId) {
        let at = self.links.iter().find(|(_, l)| l.id == link && l.first);
        if let Some(at) = at.map(|(at, _)| *at) {
            self.close_with(turn, at, Reset::NoError.code(), Why::Shutdown);
        }
    }

    /// A client has named the protocol of first calls. It gets the strangers'
    /// place, whoever's address it has: a known node's place is for what a
    /// known node does. False: that place is taken.
    pub(super) fn begins_first(&mut self, now: u64, at: usize) -> bool {
        let others = self.links.iter().filter(|(other, _)| **other != at);
        let open: Vec<Coming> = Self::waiting(others.map(|(_, l)| l)).collect();
        let Some(link) = self.links.get_mut(&at) else {
            return false;
        };
        link.first = true;
        let Some(place) = &mut link.place else {
            return false;
        };
        place.owner.is_none() || self.gate.as_a_stranger(now, place, &open)
    }

    /// The places of those whom nobody knows yet.
    pub(super) fn waiting<'l>(
        links: impl Iterator<Item = &'l Link>,
    ) -> impl Iterator<Item = Coming> {
        let open = links.filter(|l| l.verdict.is_none() || l.stage == Stage::Handshake);
        open.filter_map(|l| l.place)
    }

    /// The server of this node's first call has shown its certificates. The
    /// handshake goes on, so that it proves that it has the first one's key.
    pub(super) fn is_shown(&mut self, turn: &mut Turn<'_>, at: usize, question: [u8; 32]) {
        let three = self.links.get(&at).and_then(|l| l.three.as_ref());
        let leaf = three.filter(|t| t.len() == THREE);
        let leaf = leaf.and_then(|t| Certificate::decode(t.first()?).ok());
        let answer = match leaf.and_then(|l| l.public_key().ok()) {
            Some(key) => aspis_quic::Answer::Approved { question, key },
            None => return self.refuse(turn, at, question, Why::Handshake),
        };
        self.tell(turn, at, answer);
    }
}
