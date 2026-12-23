<!-- SPDX-FileCopyrightText: 2026 Nicole Roy -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# quinn-proto, and what ASPIS changed in it

*2026-12-22, C29. This is quinn-proto 0.11.19, with 14 later fixes from its own repository, three more put in by hand, a port to `no_std`, three new functions, BBR taken out, a seed that isn't printed, one limit for all that a connection keeps of its peer's data, and limits for what it remembers of the packets that it sent. Nothing here was sent upstream.*

## Where it comes from

- **The published crate:** quinn-proto 0.11.19 from crates.io. The SHA-256 of `quinn-proto-0.11.19.crate` is `0e750cca55fe4f0439a15d0bb529da9651e79993e8e72c61a899a36d462befbe`. Its `src/` is the same, file for file, as the tag `quinn-proto-0.11.19` of <https://github.com/quinn-rs/quinn>.
- **The later fixes:** the branch `0.11.x` of that repository, whose head was `88901258338ff2dcf9c07c95d381b00281a14c54` on 2026-12-22. It is 57 commits past the tag, and none of them is published. Those that touch only `quinn`, `quinn-udp` or the lock file aren't listed below.
- **License:** MIT or Apache-2.0, at the user's choice, © 2018 The quinn Developers (`LICENSE-MIT`, `LICENSE-APACHE`). No file of `src/` has another notice, now that BBR is gone. ASPIS's changes to quinn's files are under the same two licenses.
- **`Cargo.toml.orig`** is upstream's manifest, unchanged. `rustfmt.toml` is upstream's too, from the root of its repository: `cargo fmt --all` reads it, so it leaves upstream's lines as they are.

## Fixes taken from `0.11.x`

Each applied without a change, in this order.

| Commit | What it fixes |
|---|---|
| `5303ccc1` | Data that was read is given again when a stream is switched to unordered reads |
| `50f5519c` | A refused ordered read lost the stream's state |
| `9ba03eb5` | Transport parameters whose integers aren't in the shortest form were refused |
| `e716bf53` | A server that turned the idle timeout off still had one |
| `98c9372f` | A long reason for a close could pass the packet's limit |
| `4b52785a` | Credit for a reset stream was given twice, so the window grew |
| `77a51bdc` | MTU probes went to an address that wasn't validated |
| `a9ae122f` | A client took 0-RTT packets |
| `110a6d35` | No change in behavior: it splits `finish_packet` off, which the next fix and `handshake_answer` need |
| `9d943fbb` | A connection that its first packet closes stayed until its idle timeout |
| `e533a3fd` | A final size below what had come was taken, which broke the connection's flow control |
| `e388a7e6` | A repeated RESET_STREAM could close a good connection |
| `71e4f567` | Each octet of PADDING was a frame of its own, which costs a receiver time |
| `88901258` | The receive window could grow past its limit when it was made smaller and larger (pull request 3135) |

## Fixes put in by hand

| Source | What it fixes | Why by hand |
|---|---|---|
| `55489d21` and `4fb7c665` (pull request 3057) | A generator that gives only connection IDs in use made the endpoint loop for ever. It now gives up after 64 | Upstream's version stands on a new way to accept connections, which is left out. `accept` sends the same refusal with the functions that 0.11.19 has. Upstream's tests came along |
| `a40ce371`, NewReno's part (pull request 3113, open against `main`) | An overflow in NewReno's window | The rest of the pull request is about controllers that ASPIS doesn't choose |
| ASPIS's own, found by the seeded runs of `aspis-rpc` (2026-12-22) | A client whose handshake is complete at its end sends 1-RTT packets, which the server drops until it has the client's certificates. If a piece of those is lost, and the packets fill the congestion window, the piece was never sent again, and both ends waited for the idle timeout. A probe now takes such a piece with it, as RFC 9002, section 6.2.4 says. `crates/quic`'s test `a_lost_piece_of_the_handshake_goes_before_a_full_window` loses each datagram in turn | There is no fix to take: upstream's `main` had the same code that day |

## Fixes left out

| Commit | Why |
|---|---|
| `8edb4028` | Only in `src/crypto/rustls.rs`, quinn's own TLS adapter, which ASPIS doesn't build. `aspis-quic` has its own, and gives the protocol only when it is known. A test asks for another ClientHello, which is the case the commit fixes |
| `8a1e53da`, `0369aceb`, `f0f31151`, `9ec5320f`, `0f7a08bd`, `42b46a13`, `c27754a5`, `4872c86c`, `f05ac735`, `caac98b4`, `bb5da26c`, `28e8a3a2`, `8f60667e`, `5aebe8f7` | They change how a connection is accepted, so that TLS can be set up outside a lock. They fix nothing for ASPIS, whose engine has one thread |
| `e367976e` | About datagram frames, which are off |
| `1e46ea63` | About 0-RTT, which is off |
| `ab34a3fd`, `680bddae`, `c6f873a1` | Speed alone, for large windows |
| `ad1eff00`, `d529b185` | A new function, `RecvStream::set_window` |
| `c5bb306b` | About BBR, which ASPIS doesn't choose |

## The port to `no_std`

Upstream's crate needs `std`. The change is small, because `std` is replaced by a crate of that name:

- **`src/lib.rs`** is `no_std` without a `std` feature, and links `crates/quic-std` as `std`. Upstream's `use std::...` lines stay. Files that used the prelude for `Box`, `Vec` or `String` begin with `use std::prelude::v1::*`.
- **What asked the system for something asks the caller:** `EndpointConfig::with_sources`, `ServerConfig::with_time_source` and `ClientConfig::with_sources` are new. The old constructors, the random and hashed connection ID generators, `StdSystemTime` and `TokenMemoryCache` stay behind `cfg(feature = "std")`, which this manifest doesn't have. `Endpoint::new` panics without a seed.
- **Hash maps are ordered maps** (`BTreeMap`), which need no random key and which a peer can't make slow. So `FourTuple` got `Ord`, which the other keys had.
- **`ResetTokenTable`** holds a list of tokens for each address and compares them in constant time. An ordered map would compare them octet by octet and stop at the first that differs, which tells an attacker about the token.
- Conversions to `std::io::Error` stay behind `std`.

## What was taken out

- **BBR,** a congestion controller: the folder `src/congestion/bbr`, and with it the public types `Bbr` and `BbrConfig`. ASPIS uses NewReno, and nothing here built it. One of its files, `min_max.rs`, says that it is based on code of Google's under a BSD license, whose text upstream doesn't carry.

## What isn't printed

- **`EndpointConfig`'s `Debug`** says whether there is a seed for the endpoint's generator, and no longer shows it. ASPIS always gives one, and it is secret: the generator makes the gaps between packet numbers, the path challenges and the tokens' keys. `Endpoint`'s `Debug` prints the configuration.

## `Connection::handshake_answer`

ASPIS gets the signature and the verdict on a certificate from other servers, later. Upstream reads from the TLS session only when a packet comes, so an answer after the last packet would stay unread.

- **`crypto::Session::answer`** hands an answer to the session. By default it is refused, so other sessions are as before.
- **`Connection::handshake_answer`** calls it, and then does what follows an Initial or Handshake packet: it sends the new messages, takes the peer's transport parameters and establishes the connection. An error ends the connection as a packet's does. Outside a handshake it does nothing.
- What follows such a packet was in `process_decrypted_packet`. It moved into two functions, `accept_peer_params` and `complete_handshake`, so that both callers share it. The lines are the same.

## `Connection::remote_address_validated`

It says whether the peer has shown that it is at the address where packets go now. After a peer has moved to another address, ASPIS doesn't take that address for a proven one before this says so.

## `RecvStream::ask_to_stop`

It sends STOP_SENDING as `stop` does, and goes on reading the stream. After `stop`, whatever comes is dropped unread, and the peer still gets its acknowledgments. So a peer whose answer was on the way takes it for delivered, and this end never knows what was in it. An answer may bring sessions, which both ends count (ADR 0071, rule 5), so an end that gives a call up has to know. `crates/quic`'s test `a_stream_that_is_asked_to_stop_is_still_read` has both cases.

## What a connection keeps of its peer's data

A peer may send its streams in any order and in any pieces, and quinn keeps what can't be read yet. Upstream bounds that for each stream: 1,024 pieces, and 32 KiB of allocations that hold nothing of use. A peer may open 40 streams here, so one peer that a node has let in could make a connection of 128 KiB keep 5.2 MiB (measured by C29). The whole network server has about twice that. So the bound is for the connection now, and it counts what is really held. Everything is in `src/connection/assembler.rs` (`Keeper`), `streams/` and a few lines of `src/connection/mod.rs`.

| Change | Why |
|---|---|
| All receive streams of a connection together have 512 pieces after compacting, and 32 KiB of waste (or a quarter of what is buffered, if a caller sets windows over 128 KiB). Over the first, the connection ends with upstream's error, `too many gaps in stream buffer` | A limit for each stream is multiplied by the number of streams. A peer that means well and loses every other packet makes about 55 gaps in 128 KiB |
| The limits are looked at once for each packet, after its frames, and no longer at each frame | A packet can have over 200 frames. Each was charged with the whole packet, so a packet of small ones made quinn compact again after every 27th frame |
| A packet is counted once, however many pieces it is cut into (`loose`) | The same. It never counts less than is held |
| A piece is charged with its whole **datagram**, and no longer with its packet's payload | Packets in one datagram share its memory. A short packet behind a long one that can't be read would have kept 1,200 octets and been charged with 12 |
| A piece keeps its true size of allocation when it is found well used, and is looked at again each time | Upstream forgot the size then. What was read or overwritten later was waste that nobody saw |
| Compacting gives each run of neighbors an allocation of its own | Upstream cut all of a stream's from one. A last octet could keep 64 KiB |
| A small piece without a neighbor isn't copied again | Upstream copied each piece under 128 octets every time |
| Neighbors under 1,024 octets are merged, and no longer those under 128 | Otherwise a full window in pieces of 128 octets, without one gap, would be over the limit of 512 |
| A list gives its room back when it is empty or mostly empty: `reinit`, `clear`, and `trim` after reads | Upstream kept the capacity, for the next stream too. 40 streams that once had 1,000 pieces each would have kept 2 MiB with nothing in them |
| A handshake's CRYPTO stream has 64 pieces and 8 KiB of waste in each packet number space, and is emptied with the space | It is the same type. A stranger can send it |
| After the handshake, at most 4,096 octets of CRYPTO data wait for a gap | It is what RFC 9000, section 7.5 asks for at least. Nothing long comes then |
| `ConnectionStats::reassembly` is new: pieces, waste, how often it compacted, and the octets that it copied | The tests and the fuzz target `quic-datagram` hold the bounds to it |

**Compacting costs time,** so the tests count the octets that it copies. The worst that is known, 480 pieces which all grow by one octet at a time, copies 10 octets for each that comes, and no input of the fuzz target may cause over 32. A list compacts at the 1,025th piece and has to be at 512 then, so at least 513 frames lie between two times.

Reads that aren't in order (`RecvStream::read(false)`) keep a set of ranges besides, which isn't counted. ASPIS reads in order.

## What a connection remembers of what it sent

quinn remembers each packet until the peer says that it came, or until it counts as lost. A peer decides when it says so. **Upstream bounds the octets of those packets, and not their number,** and a short packet costs many times its size to remember. A packet that holds only acknowledgments doesn't count for the congestion window at all. Upstream forgets such packets only while they are the newest: one that asks for an acknowledgment ends their row, and the ones before it stay. So a peer that sends PINGs, and acknowledges nothing, made a connection remember more and more for as long as it wanted. A stranger could do that during a handshake. Everything is in `src/connection/spaces.rs` and `src/config/transport.rs`, with a few lines of `src/connection/mod.rs` and `stats.rs`.

| Change | Why |
|---|---|
| In each packet number space, at most 64 packets that ask for no acknowledgment are remembered, wherever they are in the row. For one more, the oldest is forgotten | Nothing in them has to be sent again. Upstream kept 1,000 of the newest |
| `TransportConfig::max_unacked_packets` is new: how many packets that do ask for one may wait in each space. Then only probes are sent, as when the congestion window is full. By default there is no limit, as before. ASPIS sets 128 | Each of them may have to be sent again, so none can be forgotten. 128 KiB are at most 110 whole packets, so this holds back only very many short ones |
| `ConnectionStats::unacknowledged` is new: both numbers | The tests and the fuzz target `quic-datagram` hold the bounds to it |

- **Probes go over the second limit, and stay few.** The time to the next one doubles until the peer acknowledges something. If that is an old packet, its age is the new sample of the round-trip time, so the next probe waits longer. The most that a test got was 142 packets.
- **What is lost with a forgotten packet:** if its acknowledgment comes after all, it does nothing. So such a packet no longer says that the network marked it for congestion, and nothing else is learned from it.

## The manifest

`Cargo.toml` is upstream's, cut to what is built. Gone are the features, which were all off; the dependencies that only they or a browser's target use (among them `ring`, `rustls`, `aws-lc-rs`, `web-time` and `ring`'s `untrusted`), and those of the tests. So none of them enters `Cargo.lock`.

## The tests

quinn-proto's own tests need `std`, `ring` and upstream's manifest, so they aren't part of ASPIS's gate. They were run once on a copy of these sources in upstream's repository, with its manifest, a `std` feature added and on, on 2026-12-22: 333 passed, and none failed. They were run again on the same day after the change to what a connection keeps, and after the one to the probes, with the same result, and after the one to what it remembers of sent packets: 332 passed, which are all that these sources have; the tests of `assembler.rs` take its limits by name, and `insert` there now asks the `Keeper` for one stream alone. ASPIS tests this copy in `crates/quic`, against the published 0.11.19 in `fuzz/quinn-oracle`, and with the fuzz target `quic-datagram`.

## Its `unsafe`, read on 2026-12-22

One function and four uses of it: `VarInt::from_u64_unchecked`, which makes a QUIC integer without looking whether it is under 2^62 (`src/varint.rs`). The uses are a stream's ID (`src/lib.rs`), two offsets in a stream (`src/connection/send_buffer.rs`) and one in a handshake (`src/connection/mod.rs`), which quinn counts itself. The type is a plain `u64`, so a number that is too large ends in a panic when it is written, never in undefined behavior.

## To update it

1. Unpack the new release, and check its SHA-256 against crates.io's index.
2. Drop the fixes above that it has, and read what else changed in the code that ASPIS builds.
3. Apply the rest of the diff between this folder and 0.11.19.
4. Run upstream's tests on a copy, then `cargo xtask lint`, `cargo xtask test --host` and `cargo xtask fuzz build`.
