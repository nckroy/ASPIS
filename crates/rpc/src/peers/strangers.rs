// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Who may begin a handshake, before anybody knows who it is.
//!
//! **A place among the known is a node's, and not an address's.** The
//! locator says whose an address is. A node has one of these places at a
//! time, however many addresses it has. So a bad one keeps nobody out but
//! itself, until there are as many bad ones as places. A node that the tree
//! has refused owns no address any more
//! ([`Locator::refused`](aspis_net::locator::Locator::refused)), so it is a
//! stranger like any other.

use alloc::vec::Vec;
use core::net::Ipv6Addr;

use aspis_object_id::Uuid;

use super::limits::{BETWEEN, FROM_KNOWN, FROM_STRANGERS, RECENT};

/// A handshake that another node began, and whose place it has: a known
/// node's, or a stranger's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Coming {
    pub(super) ip: Ipv6Addr,
    pub(super) owner: Option<Uuid>,
}

/// When handshakes were begun of late.
#[derive(Default)]
pub(super) struct Gate {
    recent: Vec<(Coming, u64)>,
}

impl Gate {
    /// Whether a handshake may begin from an address that has sent back what
    /// this node sent there, and in whose place. `owners` are the nodes that
    /// the locator has at that address, and `open` are the handshakes that
    /// aren't over.
    ///
    /// A refusal is silence: the client says its first message again by
    /// itself, and may be let in then.
    pub(super) fn admit(
        &mut self,
        now: u64,
        ip: Ipv6Addr,
        owners: impl Iterator<Item = Uuid>,
        open: impl Iterator<Item = Coming>,
    ) -> Option<Coming> {
        self.recent
            .retain(|(_, at)| now.saturating_sub(*at) < BETWEEN);
        if self.recent.len() >= RECENT {
            return None;
        }
        let open: Vec<Coming> = open.collect();
        let recent = self.recent.iter().map(|(c, _)| c);
        // These may not begin another now.
        let busy = |is: &dyn Fn(&Coming) -> bool| open.iter().chain(recent.clone()).any(is);
        if busy(&|c| c.ip == ip) {
            return None;
        }
        let mut owners = owners.peekable();
        let coming = if owners.peek().is_some() {
            let known = open.iter().filter(|c| c.owner.is_some()).count();
            if known >= FROM_KNOWN {
                return None;
            }
            let owner = owners.find(|o| !busy(&|c| c.owner == Some(*o)))?;
            Coming {
                ip,
                owner: Some(owner),
            }
        } else {
            let strangers = open.iter().filter(|c| c.owner.is_none()).count();
            if strangers >= FROM_STRANGERS || busy(&|c| c.owner.is_none()) {
                return None;
            }
            Coming { ip, owner: None }
        };
        self.recent.push((coming, now));
        Some(coming)
    }

    /// Whether a node at a known address, which began a handshake in its own
    /// place, may have the strangers' in its stead. `open` are the others'.
    pub(super) fn as_a_stranger(&mut self, now: u64, coming: &mut Coming, open: &[Coming]) -> bool {
        let recent = self.recent.iter();
        let recent = recent.filter(|(_, at)| now.saturating_sub(*at) < BETWEEN);
        let mut taken = open.iter().chain(recent.map(|(c, _)| c));
        if taken.any(|c| c.owner.is_none()) {
            return false;
        }
        // It is remembered as the stranger that it is, and only once.
        for (c, _) in self.recent.iter_mut().filter(|(c, _)| c == coming) {
            c.owner = None;
        }
        coming.owner = None;
        true
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::peers::limits::SECOND;

    fn at(host: u16) -> Ipv6Addr {
        Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, host)
    }
    fn node(n: u8) -> Uuid {
        Uuid::v8_from_hash(&[n; 16])
    }
    fn nobody() -> impl Iterator<Item = Coming> {
        core::iter::empty()
    }

    /// Handshakes that end at once leave their address behind for two
    /// seconds, and no more than so many are kept.
    #[test]
    fn as_many_addresses_are_remembered_as_there_is_room_for() {
        let mut gate = Gate::default();
        let mut try_at = |now: u64, n: u8| {
            let owner = core::iter::once(node(n));
            gate.admit(now, at(n.into()), owner, nobody()).is_some()
        };
        let many = RECENT as u8;
        for n in 0..many {
            assert!(try_at(SECOND + u64::from(n), n), "{n}");
        }
        assert!(!try_at(SECOND + 100, many), "there is no room");
        assert!(!try_at(SECOND + BETWEEN - 1, many));
        // The first is old enough, and only the first.
        assert!(try_at(SECOND + BETWEEN, many));
        assert!(!try_at(SECOND + BETWEEN, many + 1));
        assert_eq!(gate.recent.len(), RECENT);
    }

    #[test]
    fn a_known_node_has_one_place_wherever_it_comes_from() {
        let mut gate = Gate::default();
        let (bad, good) = (node(1), node(2));
        let own = |n: Uuid| core::iter::once(n);
        let first = gate.admit(1, at(1), own(bad), nobody());
        let open = [first.expect("the first one")];
        let later = 1 + BETWEEN;
        let open = || open.into_iter();
        assert_eq!(gate.admit(later, at(2), own(bad), open()), None);
        assert_eq!(gate.admit(later, at(1), own(good), open()), None);
        // Another node's address, where the bad one once was too.
        let both = [bad, good].into_iter();
        let there = gate.admit(later, at(3), both, open()).unwrap();
        assert_eq!(there.owner, Some(good));
        // Its two seconds are counted wherever it comes from too.
        assert_eq!(gate.admit(later, at(4), own(good), nobody()), None);
        assert!(
            gate.admit(later + BETWEEN, at(4), own(good), nobody())
                .is_some()
        );
    }

    #[test]
    fn strangers_and_the_known_have_places_of_their_own() {
        let known = |n: u8| Coming {
            ip: at(n.into()),
            owner: Some(node(n)),
        };
        let full: Vec<_> = (0..FROM_KNOWN as u8).map(known).collect();
        let open = || full.iter().copied();
        let mut gate = Gate::default();
        let one = core::iter::once(node(90));
        assert_eq!(gate.admit(0, at(90), one, open()), None);
        let stranger = gate.admit(0, at(91), core::iter::empty(), open());
        let stranger = stranger.expect("a stranger's place");
        assert_eq!(stranger.owner, None);
        // Strangers have one place, and one beginning in two seconds.
        let none = core::iter::empty;
        let later = BETWEEN;
        assert_eq!(gate.admit(later - 1, at(92), none(), nobody()), None);
        let open = || core::iter::once(stranger);
        assert_eq!(gate.admit(later, at(92), none(), open()), None);
        assert!(gate.admit(later, at(92), none(), nobody()).is_some());
    }
}
