// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Every limit of the calls, in one place. All are Claude's defaults, and
//! none is part of the protocol.

use crate::peers::limits::{PEERS, SECOND};

/// Calls of local clients that wait for an answer. The next one gets
/// `overloaded` at once.
pub const WAITING: usize = 32;
/// And those of one client's grant.
pub const WAITING_OF_GRANT: usize = 8;
/// And those to one node, so that one that answers nothing can't take the
/// places of the others.
pub const CALLS: Table = Table {
    total: WAITING,
    kept: 2,
    most: 16,
};
/// Request IDs that are remembered for each grant, with their deadlines.
/// Its waiting calls are among them.
pub const REMEMBERED: usize = 16;
/// How long the ID of a call without a deadline is remembered, from the
/// first time that it was sent. Its client's runtime stops its repeats 5 s
/// before.
pub const REMEMBERS: u64 = 60 * SECOND;
/// How long a call waits for a connection, if its deadline is no sooner.
pub const DIAL_WAIT: u64 = 10 * SECOND;

/// Sessions of other nodes that local clients hold, each badge by itself.
pub const IMPORTS: Table = Table {
    total: 128,
    kept: 8,
    most: 32,
};
/// Sessions of this node that others may call.
pub const EXPORTS: Table = Table {
    total: 128,
    kept: 8,
    most: 32,
};
/// Bind capabilities for other nodes that local clients hold: one for each
/// grant and node.
pub const BINDS: usize = 32;
/// And those of one grant.
pub const BINDS_OF_GRANT: usize = 8;

/// The threads that call this node's managers for others. Four is a guess:
/// two peers can then have two each. In the boot test one peer had two at
/// work, and a request waited for 0.2 s at most.
pub const WORKERS: usize = 4;
/// Of those, the ones that work for one peer at once.
pub const WORKERS_OF_PEER: usize = 2;
/// Of those, the ones that work for this node's own clients at once: they tell
/// managers that a session goes to another node, and make new badges of
/// those that come back. A client can pass a session that nobody serves.
pub const WORKERS_OF_CLIENTS: usize = 2;
/// And those for one client's grant.
pub const WORKERS_OF_GRANT: usize = 1;
/// Short requests of one peer that wait for a worker. A long one doesn't
/// wait.
pub const QUEUED: usize = 16;
/// How long after a call's time is over its worker is still waited for,
/// before the peer is told that nobody waits any more.
pub const LATE: u64 = SECOND;
/// How long managers may take to be told of all the sessions of one message
/// that go to another node, or to make new badges of those that come back.
/// One takes 0.5 to 2.5 ms in QEMU, so a manager that needs longer than this
/// is stuck, or waits for something.
pub const MARK: u64 = 2 * SECOND;
/// This many calls that ran and were reset, within [`RESETS_IN`], end the
/// peer's connection.
pub const RESETS: usize = 100;
pub const RESETS_IN: u64 = 10 * SECOND;

/// The longest body of a short frame: what fits in a message of kernel IPC
/// behind the shortest header.
pub const SHORT: usize = 952;
/// Long requests at one peer that aren't answered.
pub const LONG_UNANSWERED: usize = 2;
/// A long frame that isn't complete this long after it got the peer's place
/// is given up.
pub const LONG_IN: u64 = 30 * SECOND;
/// A long answer that its peer hasn't taken this long after a worker brought
/// it is given up. The worker keeps it until then, so a peer that never
/// reads would keep its workers for good.
pub const LONG_OUT: u64 = LONG_IN;
/// What is copied of a long body at once, and how many such pieces are in
/// one turn.
pub const PIECE: usize = 16 * 1024;
pub const PIECES: usize = 4;

/// The longest request of a node's first call, and the longest answer to it:
/// those of `aspis.ca/1`.
pub const FIRST_REQUEST: u32 = 32 * 1024;
pub const FIRST_ANSWER: u32 = 192 * 1024;

/// Messages between network servers that wait for one node to take them. One
/// that takes none of so many isn't working.
pub const NOTES: usize = 128;

/// How long after a session couldn't be closed that is tried again, and the
/// most that it grows to: each time it is twice as long.
pub const UNCLOSED_FROM: u64 = SECOND;
pub const UNCLOSED_TO: u64 = 60 * SECOND;
/// Sessions that wait to be closed again. One more, and the one that was
/// tried most often is given up: its manager answers nobody, and has it until
/// the grant ends.
pub const UNCLOSED: usize = 64;

/// Badges that are taken back from their clients in one turn: each is a walk
/// through whatever the client made of it.
pub const RELEASES: usize = 16;

/// How many calls that nobody waits for any more are still read for one node,
/// beside those that somebody waits for, so that the sessions that they bring
/// are given back: as many as that node may have given sessions. There is no
/// limit of time, since each ends with its connection.
pub const LEFT_OF_NODE: usize = EXPORTS.most;

/// How long the client of a call that found no place is told to wait. This
/// and the next are guesses: in the boot test nobody had to ask again. A call
/// has its place for one round trip, 0.25 to 0.5 s in QEMU, and a long one its
/// worker for 1.5 to 3 s.
pub const RETRY: u64 = SECOND / 10;
/// And the caller of a long request that found no worker.
pub const RETRY_LONG: u64 = SECOND;

/// How a table is shared between the peers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Table {
    pub total: usize,
    /// Kept for each peer, whatever the others do.
    pub kept: usize,
    /// The most for one.
    pub most: usize,
}

impl Table {
    /// Whether a peer that has `own` places may take one more, when the
    /// peers have so many each, itself among them.
    pub fn admits(&self, own: usize, all: impl Iterator<Item = usize>) -> bool {
        let shared = self.total.saturating_sub(PEERS * self.kept);
        let used: usize = all.map(|n| n.saturating_sub(self.kept)).sum();
        own < self.most && (own < self.kept || used < shared)
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;

    #[test]
    fn a_peer_keeps_its_places_whatever_the_others_do() {
        let t = IMPORTS;
        let mut all = [0_usize; PEERS];
        // Seven take all that they can get.
        while let Some(p) = (1..PEERS).find(|p| t.admits(all[*p], all.iter().copied())) {
            all[p] += 1;
        }
        for _ in 0..t.kept {
            assert!(t.admits(all[0], all.iter().copied()));
            all[0] += 1;
        }
        assert!(!t.admits(all[0], all.iter().copied()));
        assert!(all.iter().sum::<usize>() <= t.total);
        assert!(all.iter().all(|n| *n <= t.most));
    }
}
