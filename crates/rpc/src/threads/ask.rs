// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the other threads ask the engine: a message of one process to
//! itself, which nobody else ever sees.

use alloc::vec::Vec;

use aspis_object_id::ObjectId;

use crate::calls::{NoNode, State};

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
}

/// Every answer, by its octet.
const TOLD: [Told; 9] = [
    Told::Here,
    Told::Done,
    Told::No(NoNode::NotANode),
    Told::No(NoNode::Full),
    Told::No(NoNode::NoRoom),
    Told::Is(State::Connected),
    Told::Is(State::Trying),
    Told::Is(State::Idle),
    Told::Is(State::NoAddress),
];

impl Told {
    pub(super) fn encode(self) -> [u8; 1] {
        let at = TOLD.iter().position(|t| *t == self);
        [at.and_then(|i| u8::try_from(i).ok()).unwrap_or(u8::MAX)]
    }

    pub(super) fn decode(octets: &[u8]) -> Option<Told> {
        match octets {
            [t] => TOLD.get(usize::from(*t)).copied(),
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
        };
        let mut octets = Vec::from([kind]);
        octets.extend(grant.into_iter().flat_map(|g| g.to_be_bytes()));
        octets.extend(node.into_iter().flat_map(|n| *n.as_octets()));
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
        for ask in [
            Ask::Node { grant: 7, node },
            Ask::State { node },
            Ask::EndGrant { grant: u32::MAX },
            Ask::Whose,
        ] {
            let mut octets = ask.encode();
            assert_eq!(Ask::decode(&octets), Some(ask));
            octets.pop();
            assert_eq!(Ask::decode(&octets), None);
        }
        for told in TOLD {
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
