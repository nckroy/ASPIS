// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the other threads ask the engine: a message of one process to
//! itself, which nobody else ever sees.

use alloc::vec::Vec;

use core::net::Ipv6Addr;

use aspis_net::locator::Location;
use aspis_object_id::ObjectId;

use crate::calls::first::NoFirst;
use crate::calls::{NoNode, State};
use crate::peers::{Why, tls::THREE};

/// A question under the badge [`ASKS`](super::ASKS).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ask {
    /// A bind capability for a node, for the client of this grant.
    Node { grant: u32, node: ObjectId },
    /// How this node stands with that one.
    State { node: ObjectId },
    /// The client of this grant has ended.
    EndGrant { grant: u32 },
    /// Which of the capabilities that come with it are the engine's
    /// endpoint. A worker asks it of what a manager gave: only the kernel
    /// knows, and it says so to nobody but the endpoint's owner. The answer
    /// is a [`Whose`].
    Whose,
    /// The certificates of whoever is at this address, for the first call
    /// that the client of this grant makes.
    FirstChain { grant: u32, to: Location },
    /// What came of that call. Its request has this many octets, and is in
    /// the memory object that comes with it.
    FirstCall { grant: u32, length: u32 },
}

/// The badge of each capability that came with an [`Ask::Whose`], or 0.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Whose(pub(super) [u64; 3]);

impl Whose {
    pub(super) fn encode(self) -> Vec<u8> {
        self.0.iter().flat_map(|b| b.to_be_bytes()).collect()
    }

    pub(super) fn decode(octets: &[u8]) -> Option<Whose> {
        let (words, rest) = octets.as_chunks::<8>();
        let words: &[[u8; 8]; 3] = words.try_into().ok()?;
        rest.is_empty()
            .then(|| Whose(words.map(u64::from_be_bytes)))
    }
}

/// The answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Told {
    /// The capability comes with it.
    Here,
    No(NoNode),
    Is(State),
    Done,
    /// There is nothing to give for a first call.
    First(NotFirst),
    /// A memory object comes with it, for a short time. It has these parts,
    /// one after another: the certificates, or the answer alone. `failed`: the
    /// answer is an error's envelope.
    Lent {
        failed: bool,
        parts: [u32; THREE],
    },
}

/// Why, as far as the method says it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum NotFirst {
    NotYet,
    NoPlace,
    NoConnection,
    NoAnswer,
    BadCertificate,
}

impl NotFirst {
    /// None: it is this process's own fault.
    pub(super) fn of(no: NoFirst) -> Option<NotFirst> {
        Some(match no {
            NoFirst::NotYet => NotFirst::NotYet,
            NoFirst::NoPlace => NotFirst::NoPlace,
            NoFirst::NoConnection => NotFirst::NoConnection,
            NoFirst::BadRequest => return None,
            NoFirst::Over(why) if Why::is_over_a_certificate(why) => NotFirst::BadCertificate,
            NoFirst::Over(_) => NotFirst::NoAnswer,
        })
    }
}

/// The octet before what [`Told::Lent`] has.
const LENT: u8 = 0x80;

/// Every other answer, by its octet.
const TOLD: [Told; 14] = [
    Told::Here,
    Told::Done,
    Told::No(NoNode::NotANode),
    Told::No(NoNode::Full),
    Told::No(NoNode::NoRoom),
    Told::Is(State::Connected),
    Told::Is(State::Trying),
    Told::Is(State::Idle),
    Told::Is(State::NoAddress),
    Told::First(NotFirst::NotYet),
    Told::First(NotFirst::NoPlace),
    Told::First(NotFirst::NoConnection),
    Told::First(NotFirst::NoAnswer),
    Told::First(NotFirst::BadCertificate),
];

impl Told {
    pub(super) fn encode(self) -> Vec<u8> {
        if let Told::Lent { failed, parts } = self {
            let mut octets = Vec::from([LENT, failed.into()]);
            octets.extend(parts.iter().flat_map(|p| p.to_be_bytes()));
            return octets;
        }
        let at = TOLD.iter().position(|t| *t == self);
        Vec::from([at.and_then(|i| u8::try_from(i).ok()).unwrap_or(u8::MAX)])
    }

    pub(super) fn decode(octets: &[u8]) -> Option<Told> {
        match octets {
            [t] => TOLD.get(usize::from(*t)).copied(),
            [LENT, failed @ (0 | 1), parts @ ..] => {
                let (parts, rest) = parts.as_chunks::<4>();
                let parts: &[[u8; 4]; THREE] = parts.try_into().ok()?;
                rest.is_empty().then(|| Told::Lent {
                    failed: *failed == 1,
                    parts: parts.map(u32::from_be_bytes),
                })
            }
            _ => None,
        }
    }
}

impl Ask {
    pub(super) fn encode(&self) -> Vec<u8> {
        let (kind, grant, node) = match self {
            Ask::Node { grant, node } => (0, Some(grant), Some(node)),
            Ask::State { node } => (1, None, Some(node)),
            Ask::EndGrant { grant } => (2, Some(grant), None),
            Ask::Whose => (3, None, None),
            Ask::FirstChain { grant, .. } => (4, Some(grant), None),
            Ask::FirstCall { grant, .. } => (5, Some(grant), None),
        };
        let mut octets = Vec::from([kind]);
        octets.extend(grant.into_iter().flat_map(|g| g.to_be_bytes()));
        octets.extend(node.into_iter().flat_map(|n| *n.as_octets()));
        match self {
            Ask::FirstChain { to, .. } => {
                octets.extend(to.ip().octets());
                octets.extend(to.port().to_be_bytes());
            }
            Ask::FirstCall { length, .. } => octets.extend(length.to_be_bytes()),
            _ => {}
        }
        octets
    }

    pub(super) fn decode(octets: &[u8]) -> Option<Ask> {
        let (kind, rest) = octets.split_first()?;
        let id = |octets: &[u8]| octets.try_into().ok().map(ObjectId::from_octets);
        match kind {
            0 => {
                let (grant, node) = rest.split_first_chunk()?;
                let (grant, node) = (u32::from_be_bytes(*grant), id(node)?);
                Some(Ask::Node { grant, node })
            }
            1 => Some(Ask::State { node: id(rest)? }),
            2 => {
                let grant = u32::from_be_bytes(rest.try_into().ok()?);
                Some(Ask::EndGrant { grant })
            }
            3 if rest.is_empty() => Some(Ask::Whose),
            4 => {
                let (grant, rest) = rest.split_first_chunk()?;
                let (ip, port) = rest.split_first_chunk::<16>()?;
                let port = u16::from_be_bytes(port.try_into().ok()?);
                let grant = u32::from_be_bytes(*grant);
                let to = Location::new(Ipv6Addr::from(*ip), port)?;
                Some(Ask::FirstChain { grant, to })
            }
            5 => {
                let (grant, length) = rest.split_first_chunk()?;
                let grant = u32::from_be_bytes(*grant);
                let length = u32::from_be_bytes(length.try_into().ok()?);
                Some(Ask::FirstCall { grant, length })
            }
            _ => None,
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use aspis_object_id::well_known;

    #[test]
    fn they_come_back() {
        let node = well_known::reserved(0x022c).unwrap();
        let ip = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 1, 2);
        let to = Location::new(ip, 51_515).unwrap();
        for ask in [
            Ask::Node { grant: 7, node },
            Ask::State { node },
            Ask::EndGrant { grant: u32::MAX },
            Ask::Whose,
            Ask::FirstChain { grant: 9, to },
            Ask::FirstCall {
                grant: 9,
                length: 32_768,
            },
        ] {
            let mut octets = ask.encode();
            assert_eq!(Ask::decode(&octets), Some(ask));
            octets.pop();
            assert_eq!(Ask::decode(&octets), None);
        }
        let lent = |failed| Told::Lent {
            failed,
            parts: [1, 0, u32::MAX],
        };
        for told in TOLD.into_iter().chain([lent(false), lent(true)]) {
            assert_eq!(Told::decode(&told.encode()), Some(told));
        }
        assert_eq!(Told::decode(&[TOLD.len() as u8]), None);
        assert_eq!(Told::decode(&[]), None);
        let whose = Whose([0, 16, u64::MAX]);
        let mut octets = whose.encode();
        assert_eq!(Whose::decode(&octets), Some(whose));
        octets.push(0);
        assert_eq!(Whose::decode(&octets), None);
        assert_eq!(octets.get(..23).and_then(Whose::decode), None);
    }
}
