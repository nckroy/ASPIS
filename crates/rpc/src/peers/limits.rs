// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Every limit of the engine, in one place. The ones of a connection itself,
//! such as its windows, are [`aspis_quic::config`]'s. All are Claude's
//! defaults, and none is part of the protocol.

/// The node's count in a second: it counts nanoseconds.
pub const SECOND: u64 = aspis_time::SECOND;

/// The UDP port of a node's network server, for what it dials too, so that
/// where a peer comes from is also where it can be dialed.
pub const PORT: u16 = 51515;

/// Connections at once, with [`PEERS`] peers and two to spare.
pub const CONNECTIONS: usize = 10;
/// Peers at once.
pub const PEERS: usize = 8;
/// Connections with one peer.
pub const PER_PEER: usize = 2;
/// Handshakes that this node has begun, with its own first call for as long as
/// that lasts. Handshakes have places of their own
/// beside [`CONNECTIONS`].
pub const DIALED: usize = 2;
/// Handshakes that others have begun.
pub const COMING: usize = FROM_STRANGERS + FROM_KNOWN;
/// Of those, the ones from addresses where the locator has no node, and the
/// first call of a node, until it is over.
pub const FROM_STRANGERS: usize = 1;
/// And the ones from known nodes, each of which has one at a time. So it
/// takes as many bad nodes, which the tree still lists, to keep a good one
/// out.
pub const FROM_KNOWN: usize = 3;
/// The time between two handshakes from one address, between two of one
/// known node, and between two of strangers.
pub const BETWEEN: u64 = 2 * SECOND;
/// Addresses that are remembered for [`BETWEEN`]. When they are as many,
/// nobody new is let in until one is old enough.
pub const RECENT: usize = 16;
/// Signatures that wait while one is being made. No handshake has two
/// questions at once, so there are never more.
pub const SIGNATURES_WAITING: usize = DIALED + COMING - 1;

/// The time for the questions that one end asks with no packet from its
/// peer in between. The peer's idle timeout of 30 s runs in that time.
pub const SILENCE: u64 = 20 * SECOND;
/// The time for a handshake. At the end that dialed it lasts until the
/// peer's hello has come.
pub const HANDSHAKE: u64 = 60 * SECOND;
/// The time in which an address that was dialed must have sent something. A
/// node answers a first packet at once, with Retry, however busy it is.
pub const FIRST_ANSWER: u64 = 6 * SECOND;
/// The time that a server waits for the client's hello.
pub const HELLO: u64 = 10 * SECOND;
/// The time in which the request of a node's first call must be whole, once
/// the handshake is over. Its client has the strangers' one place.
pub const FIRST_REQUEST: u64 = HELLO;
/// The time for the whole of a first call, once the handshake is over.
pub const FIRST_CALL: u64 = 60 * SECOND;
/// The time between two tries of a question that got no answer.
pub const AGAIN: u64 = SECOND;
/// The wait after the first attempt that failed. Each one after it doubles
/// it, up to [`LONGEST_WAIT`].
pub const FIRST_WAIT: u64 = SECOND;
pub const LONGEST_WAIT: u64 = 60 * SECOND;
/// After this long the second of two connections is closed, if it hasn't
/// ended by itself.
pub const LEAVING: u64 = 90 * SECOND;
/// Nodes that the engine tries to reach, or waits to try again.
pub const WANTED: usize = 64;

/// Datagrams outside any connection that wait to be sent. A stranger can
/// have them made, so one that finds no room is dropped.
pub const STATELESS: usize = 8;

/// The octets of a page.
pub const PAGE: usize = 4096;
/// The longest frame that is put together for a peer before it is given
/// on: one for each peer.
pub const FRAMES: usize = 256 * 1024;
/// The heap of the process that runs the engine. With every limit full at
/// once, by peers that don't mean well, a quarter of it is still free
/// (`fuzz/gate/tests/peers_heap.rs`), because a full heap ends the process:
/// 7.8 MiB are in use then, with what the allocator adds. The calls have
/// 4 MiB of that, and of those 2 MiB are frames ([`FRAMES`]).
pub const HEAP: usize = 11 * 1024 * 1024;
