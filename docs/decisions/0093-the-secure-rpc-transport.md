<!-- SPDX-FileCopyrightText: 2026 Nicole Roy -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# 0093. The secure RPC transport

- **Status:** Proposed
- **Date:** 2026-12-22

## Context

Accepted records say that nodes call each other with RPC over QUIC and TLS 1.3 ([0020](0020-realm-certificate-authority.md), rule 3; [0064](0064-the-call-header-and-wire-encoding.md), rules 12 and 13), with hybrid keys and composite signatures ([0003](0003-hybrid-post-quantum-cryptography.md), rule 5), and that each node's network server holds proxies for what lies elsewhere ([0004](0004-network-transparency-and-failure.md), rule 5). They leave open which libraries do it, how many connections there are and which one a call uses, what the limits are, and what a session's life across nodes is. The [design backlog](../design/design-backlog.md#m4-a-founding-node-with-an-identity) asks this in D65, D66 and D67. C29 builds the answer ([build plan](../design/build-plan.md)).

**Terms.** ALPN is application-layer protocol negotiation, by which the two ends of a TLS connection agree on a protocol. The **tree** is the authorization tree ([0016](0016-authorization-sparse-merkle-tree.md)). The **engine** is the part of the network server that owns the connections, and the **peer** is the node at the other end of one. An **export** is a session of this node that a peer may call, and an **import** is a proxy for a session elsewhere. A **stranger** is whoever hasn't shown a certificate yet.

Two facts shaped this record:

- **A TLS library wants a signature and a verdict on a certificate at once.** Here the key is in the key service ([0086](0086-key-records-and-the-key-service.md), proposed), and the verdict needs the date and the tree. Each is another server, which may take seconds. A TLS server signs before it knows who is there. So if the engine waited, any stranger could stop every call on the node.
- **A full heap ends the process,** and with it every connection. So what others can make the node keep needs a bound.

**This is the first version. It says of each rule whether it is built, planned or open.** What is built is two libraries, `crates/quic` (`aspis-quic`) and `crates/rpc` (`aspis-rpc`), tested on the host. **No program uses them yet, and nothing here has run on ASPIS.** Without a realm's certificates, which come with C36, a production node opens no connection and answers none.

Claude drafted this record. **Its choices are Claude's defaults. The project owner hasn't decided any of them.**

## Decision

1. **The libraries are rustls and quinn-proto.** *Built.*
   - rustls is 0.24.0-dev.4, unmodified and pinned exactly. **It is a pre-release.** Its cryptography is `aspis-crypto`'s ([0069](0069-cryptography-libraries.md)), and nothing else's.
   - quinn-proto is 0.11.19, vendored in `third_party/quinn-proto` with changes: it runs without `std`, it takes a late answer (rule 3), and its memory has bounds (rule 9). `PATCHES.md` beside it names every change, and each later fix of upstream's that was taken or left out.
   - Neither needs `std` or an async runtime.
   - QUIC sends no datagram frames, and congestion control is NewReno, the simplest.
   - quinn stretches one fresh seed from the entropy service with a generator of its own, for the gaps in packet numbers and the like. No key but a token's comes from it.
2. **What TLS accepts is one choice of each kind.** *Built, but for one open question.*
   - TLS 1.3 alone. The key exchange is `X25519MLKEM768`, and the cipher ChaCha20-Poly1305 with SHA-256. QUIC itself fixes AES-128-GCM for a connection's first packets, whose keys are public.
   - The signature is the composite of ML-DSA-65 and RSA-3072 ([0020](0020-realm-certificate-authority.md), rule 1), with the private-use number **`0xFE10`** and an empty context, as in the draft `draft-ietf-tls-composite-mldsa-01` of 21 December 2026. When the draft becomes an RFC, its number replaces ours.
   - Both ends show a certificate. There are no session tickets, no resumption and no early data. The server name is the fixed `node.invalid`, and isn't sent.
   - **Open (Q21 of the project owner's questions): AES-128-GCM.** rustls refuses to run over QUIC unless its list has that cipher. The code lists it last, as Claude's default. Nothing selects it: a server passes it over, and a client ends the handshake if a server picks it. [0069](0069-cryptography-libraries.md), rule 6 says that no TLS number may select it, and doesn't speak of a list. If the answer is no, rustls gets a small patch, and nothing else changes.
3. **A handshake that needs an answer is run again when the answer is there.** *Built.*
   - The run that lacks the answer fails and is dropped, and nothing of it leaves the node. The engine hands the question to another thread. Then the same handshake runs from its first octet, with the same octets from the peer and the same randomness, and gets further. So it ends in the same transcript, and the signature fits.
   - What a new run says must equal what an earlier one had already sent. Otherwise the handshake ends.
   - A handshake runs at most 4 times. Its seed is as secret as its ephemeral key, and is cleared with it.
   - **Handshake messages that come across a change of keys are refused,** also when they are split over two calls (RUSTSEC-2026-0285 is about this fault).
4. **Who a peer is.** *Built, on test certificates. The tree's side is planned.*
   - The certificate is checked with `aspis-x509` ([0083](0083-the-certificate-profile-and-its-library.md), proposed) for the purpose of a node, against the realm's root, at the time service's date with no leeway. **Without a date there is no connection.**
   - Then the tree is asked about the certificate, its CA's, and the node itself. A node that is revoked, absent or not active is refused.
   - **A node that was dialed must be the one that was meant.** One that dialed us may be any node of the realm but ourselves.
   - Only a finished handshake tells the locator where a node is ([0089](0089-node-networking.md), rule 5, proposed).
   - **The verdict isn't for good.** The connection closes when the first of the certificates ends, when the tree revokes one of them or the node, or when the tree's last answer no longer stands. That is for as long as the realm lets a node go without a newer root. The tree is asked again when it may have changed, and at the latest when half of that time is gone. This is [0020](0020-realm-certificate-authority.md), rule 7.
   - **The engine takes no count of the tree's changes.** The tree's service counts from its own start, so a count that is lower may be the newer one. Whoever answers for the tree says only that something may have changed, also when that service was started again. News that comes often costs one question a second for each peer.
   - **The date is asked for again with the tree,** and when it was corrected or the node slept. Then the end of the certificates is worked out again: a node's count stands still in sleep, and a date can be wrong ([0088](0088-time-on-a-node-and-between-nodes.md), proposed). While there is no date, the last end holds.
   - **Planned:** C30a's library answers for the tree. Until it is joined, production has a tree that lists nobody.
5. **One connection for each pair of nodes, with calls both ways.** *The connections are built. The calls are planned.*
   - **Each end says hello first:** the method `peer_hello`, alone on the end's first one-way stream, with one number. The number stands for all that the end holds of its peer. It is drawn at random when the end holds nothing, and dropped with the last connection that carried it.
   - A server says hello when it is connected, so after its verdict. A client says it when the server's has come. **A connection is confirmed at an end once the peer's hello is there,** and only then does that end send calls on it.
   - **If a second connection is confirmed, both ends keep the same one,** because they compare the same things. If the peer's number is a new one, the peer has lost what it held, and the new connection stays. If it is the same, both dialed at once: the one that the node with the lower ID opened stays, or the first of two by one node. Neither end uses the moment at which it saw something, since the two see it seconds apart.
   - The other connection takes no new calls. It ends after 30 seconds without traffic, or is closed after 90.
   - Sessions belong to the peer and not to a connection. They end when its last connection does.
   - A peer has at most two connections. A third takes the place of one that is leaving, or is refused.
6. **Three ALPN names.** `aspis-rpc/1` is for RPC. *Built.* `aspis-enroll/1` (C36) and `aspis-time/1` (C34b) are reserved for the two calls that come before a node has a certificate or a date. *Planned.*
7. **Codes that close a connection:** 0x10, another connection stays; 0x11, a certificate isn't in force; 0x12, no place; 0x13, a rule was broken. *Built.* The six codes that reset a stream are the [call-language note's](../design/call-language.md#quic-resets).
8. **What a stranger can use up is small.** *Built.*
   - A first packet from an address without a valid token gets a Retry, and nothing is kept for it.
   - At most 6 handshakes run at once: 2 that this node dialed and 4 that came. Of those 4, one is for strangers, and 3 are for known nodes: those that the locator has at the address that the handshake comes from. One address has one handshake at a time, and begins one every 2 seconds. So does one known node, wherever it comes from. All strangers together have one, and begin one every 2 seconds.
   - **A place is a node's and not an address's,** so a bad node with many addresses has one place. **When the tree refuses a node that was let in, the locator no longer counts it as known.** A node whose handshake is refused keeps what it had, because anybody can show an old certificate of a good node.
   - **Over these limits the node is silent,** so the client asks again by itself.
   - One signature is asked for at a time.
   - Questions that follow each other with nothing from the peer in between have 20 seconds together, since the peer gives up after 30 seconds of silence. A handshake has 60 seconds. At the end that dialed, that includes the peer's hello. A server waits 10 seconds for the client's.
   - A handshake message has at most 4 KiB, a chain of certificates at most 9 of them, and all handshake octets of an end 32 KiB.
   - **A stranger with a real address can keep the one open place busy.** Known peers and the node's own dialing go on. So a node that this one has never met, and that nobody configured, may have to wait for as long as that goes on, or be dialed from here.
9. **The limits of a connection.** *Built. None is part of the protocol, and each is one constant.*

   | Limit | Value |
   |---|---|
   | Peers, connections | 8, 10 |
   | Streams that a peer may have open | 32 in both directions, 8 in one |
   | Octets sent and not yet read | 64 KiB for a stream, 128 KiB for a connection |
   | Octets kept until the peer has them | 128 KiB |
   | Idle timeout | 30 s |
   | Keep-alive | Every 10 s, while something is held of the peer |
   | A datagram's payload | 1,200 octets, then probed up to 1,452 |
   | Packets remembered until the peer has them | For each of QUIC's three packet number spaces, 128 that ask for an acknowledgment and the last 64 that don't. At 128, only probes are sent |
   | Pieces of streams, for a connection | 512 after neighbors are joined, and 32 KiB that only small pieces keep alive. Over it, the connection ends |
   | After an attempt to connect fails | 1 s, doubling to 60 s |

   - **The bound on pieces counts all of a connection's streams together.** quinn counts each stream alone, so that one peer could make a connection keep 5.8 MiB. Now the most that was measured is 0.5 MiB. A peer that means well makes about 55 gaps when it loses every other packet of a full window.
   - **The bound on remembered packets is ours too.** quinn bounds the octets that are on their way, and not how many packets they are in. A peer that acknowledged nothing could fill the heap, even a stranger during its handshake.
   - **The heap has 11 MiB. With every limit full at once, a quarter of it is still free.** A test runs the whole engine that way and holds the constant to it. It adds the long messages of rule 11, which aren't built, by their size.
   - An idle timeout of 30 seconds is shorter than the 38 for which a dead router can go unnoticed ([0089](0089-node-networking.md), Consequences). So the connection ends, and the next address is tried.
10. **The port is UDP 51515,** for what a node dials too, so where a peer comes from is where it can be dialed. *Built in the engine. The IP server's table has the same number.*
11. **Long messages.** *Planned, but for the limit.* A message's body has at most 256 KiB between nodes. The limit is built. An end sends one long message at a time on a connection, and a receiver has one place for each peer, so that messages can't block each other.
12. **The network server's threads that serve client calls are active.** *Planned.* [0051](0051-scheduling-timers-and-deadlines.md), rule 3 has them passive unless a later record says why they can't be. **They can't:** a passive server answers without waiting for an event, and a call to another node waits for the network. A thread that ran on the caller's time would hold it for as long as another node wants. So the engine has a scheduling context of its own, and keeps the client's reply object until the answer comes. The limits on calls for each peer and each client stand in for the donated time.
13. **Remote sessions.** *Planned.*
    - RPC session 0 is `aspis.rpc.node/1`, with one method that forwards a bind. A client asks its own network server for a node through `aspis.rpc.peers/1`.
    - A session is remote because of the grant that it was bound through. Before a session leaves its node, its manager is told with `session_exported` (`0xFF09`), so that it keeps answers for the full time ([0071](0071-the-call-runtime.md), rule 4). A manager that doesn't know the method can't have its sessions exported.
    - **Each peer has a `remote` grant of its own at each manager that peers may reach,** so the manager's own limits keep one peer from using up what the others need.
    - Exports and imports are counted for each peer, and die with its last connection.
14. **Deadlines and repeats.** *The arithmetic is built. The rest is planned.* A call takes the time that is left along with it, less the round trip ([0071](0071-the-call-runtime.md), rule 7). A call without a deadline gets 30 seconds. An ID isn't sent again after `indeterminate`.
15. **The program is `network-server`.** *Planned.* Its restart class is restart, and it isn't critical ([0082](0082-supervision-of-system-servers.md)). It is never dumped or debugged, because it holds every connection's keys. It says that it is ready before it has a certificate, a key, a date or an address.
16. **Left to C29b,** which comes before the first user of each: server streams between nodes, resumption, and page faults across nodes ([0057](0057-memory-objects-and-the-pager-protocol.md), rule 9). Until then a method that opens a stream, or passes a memory object, answers `capability_not_remotable`. *Planned.* Early data, content hashes and passing a session on to a third node have no chunk yet. *Open.*
17. **Tests.**
    - *Built:* every rule marked built has tests on the host. Two engines meet over a network that loses, delays, repeats and reorders packets, with verdicts that take up to 5 seconds and with restarts: 2,000 seeded runs for each change and 40,000 nightly with a stand-in for TLS, and a few dozen with the real one. In the end both must have the same one connection, and nothing that both had confirmed may be lost without a cause. `aspis-quic` also meets the unmodified quinn-proto. The fuzz targets are `quic-datagram`, `quic-handshake`, `rpc-frame` and `rpc-translate`.
    - *Owed:* each target's CPU-hour and coverage review ([0068](0068-the-fuzzing-and-differential-testing-gate.md), rule 5).
    - *Planned:* a target for calls, two nodes with managers and clients on the host, and a hostile peer in QEMU.
    - **Not tested against any other TLS library.** No other one has our signature's number.

## Consequences

- **The handshake costs a second run of its key exchange for each question.** In return, nothing on the node waits for the key service, and rustls isn't patched. A new version of rustls that draws its randomness in another order would still work. One whose runs can't be repeated wouldn't, and a test would say so.
- **One handshake runs at a time in a process,** since rustls takes its randomness through a static. The engine has one thread, so nothing waits for this. Tests take turns.
- **ASPIS carries a changed quinn-proto,** and has to move the changes to each new version. The tests against the unmodified one show that the two still understand each other.
- **An approved node can still do harm within its limits:** it can end its own connections, and keep its own places busy. Three such nodes together can keep the three places for known nodes busy, until the tree revokes them. The node's own dialing goes on, with 2 places in which the nodes that it wants take turns. Which node may call what is C39's to decide.
- **[0051](0051-scheduling-timers-and-deadlines.md), rule 3 gets a pointer to rule 12.** Other accepted records change when the code that they speak of is built: [0070](0070-the-object-id-format.md), rule 5 (two numbers), [0071](0071-the-call-runtime.md), rules 4, 5 and 7, [0072](0072-the-bind-interface-and-bootstrap-binding.md), rules 5 and 6, [0073](0073-the-root-server-and-the-boot-manifest.md), rule 2 and [0082](0082-supervision-of-system-servers.md), rule 2.
- **[0069](0069-cryptography-libraries.md), rule 6 waits for the answer to Q21** (rule 2).
- **Still open:** how much of a core the server gets, and how long a handshake takes on the target; what a session's life across a long break is; more than 256 KiB in a message; and whether the peer's certificate may be renewed without a new connection, which C36 has to say.

## References

- [RFC 9846, TLS 1.3](https://www.rfc-editor.org/info/rfc9846), which replaces RFC 8446
- [RFC 9000, QUIC](https://www.rfc-editor.org/info/rfc9000), and [RFC 9001, TLS in QUIC](https://www.rfc-editor.org/info/rfc9001)
- [`draft-ietf-tls-composite-mldsa-01`](https://datatracker.ietf.org/doc/draft-ietf-tls-composite-mldsa/01/), a draft of 21 December 2026
- [rustls](https://github.com/rustls/rustls) and [quinn](https://github.com/quinn-rs/quinn)
- [RUSTSEC-2026-0285](https://rustsec.org/advisories/RUSTSEC-2026-0285.html), handshake messages across a change of keys
- [The call-language specification](../design/call-language.md), for frames, translation, resets and deadlines
