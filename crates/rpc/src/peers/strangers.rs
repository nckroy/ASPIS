// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Who may begin a handshake, before anybody knows who it is.

use alloc::vec::Vec;
use core::net::Ipv6Addr;

use super::limits::{BETWEEN, COMING, FROM_STRANGERS, RECENT};

/// A handshake that another node began and that isn't over.
#[derive(Clone, Copy)]
pub(super) struct Coming {
    pub(super) ip: Ipv6Addr,
    pub(super) known: bool,
}

/// When handshakes were begun of late.
#[derive(Default)]
pub(super) struct Gate {
    recent: Vec<(Ipv6Addr, u64)>,
    stranger: Option<u64>,
}

impl Gate {
    /// Whether a handshake may begin from an address that has sent back what
    /// this node sent there. `known` says that the locator has it.
    ///
    /// A refusal is silence: the client says its first message again by
    /// itself, and may be let in then.
    pub(super) fn admit(
        &mut self,
        now: u64,
        ip: Ipv6Addr,
        known: bool,
        coming: impl Iterator<Item = Coming> + Clone,
    ) -> bool {
        let fresh = |at: u64| now.saturating_sub(at) < BETWEEN;
        self.recent.retain(|(_, at)| fresh(*at));
        let strangers = coming.clone().filter(|c| !c.known).count();
        let busy = coming.clone().count() >= COMING
            || coming.clone().any(|c| c.ip == ip)
            || self.recent.iter().any(|(of, _)| *of == ip)
            || self.recent.len() >= RECENT;
        if busy || (!known && (strangers >= FROM_STRANGERS || self.stranger.is_some_and(fresh))) {
            return false;
        }
        self.recent.push((ip, now));
        if !known {
            self.stranger = Some(now);
        }
        true
    }
}
