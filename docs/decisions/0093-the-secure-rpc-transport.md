<!-- SPDX-FileCopyrightText: 2026 Nicole Roy -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# 0093. The secure RPC transport

- **Status:** Proposed
- **Date:** 2026-12-22, updated 2026-12-25

## Context

Accepted records say that nodes call each other with RPC over QUIC and TLS 1.3 ([0020](0020-realm-certificate-authority.md), rule 3; [0064](0064-the-call-header-and-wire-encoding.md), rules 12 and 13), with hybrid keys and composite signatures ([0003](0003-hybrid-post-quantum-cryptography.md), rule 5), and that each node's network server holds proxies for what lies elsewhere ([0004](0004-network-transparency-and-failure.md), rule 5). They leave open which libraries do it, how many connections there are and which one a call uses, what the limits are, and what a session's life across nodes is. The [design backlog](../design/design-backlog.md#m4-a-founding-node-with-an-identity) asks this in D65, D66 and D67. C29 builds the answer ([build plan](../design/build-plan.md)).

**Terms.** ALPN is application-layer protocol negotiation, by which the two ends of a TLS connection agree on a protocol. The **tree** is the authorization tree ([0016](0016-authorization-sparse-merkle-tree.md)). The **engine** is the part of the network server that owns the connections, and the **peer** is the node at the other end of one. An **export** is a session of this node that a peer may call, and an **import** is a proxy for a session elsewhere. A **stranger** is whoever hasn't shown a certificate yet.

Two facts shaped this record:

- **A TLS library wants a signature and a verdict on a certificate at once.** Here the key is in the key service ([0086](0086-key-records-and-the-key-service.md), proposed), and the verdict needs the date and the tree. Each is another server, which may take seconds. A TLS server signs before it knows who is there. So if the engine waited, any stranger could stop every call on the node.
- **A full heap ends the process,** and with it every connection. So what others can make the node keep needs a bound.

**It says of each rule whether it is built, planned or open.** What is built is two libraries, `crates/quic` (`aspis-quic`) and `crates/rpc` (`aspis-rpc`), and the program over them, `network-server` (rule 15). The cryptography that rustls needs is in a third library, `crates/tls` (`aspis-tls`), since the client for public time servers needs it too ([0088](0088-time-on-a-node-and-between-nodes.md), rule 11, proposed). **The program runs on QEMU since 2026-12-24.** In a boot test, a node and a program beside QEMU call each other's managers and pass each other sessions, with certificates of a test realm (rule 17). **Without a realm's certificates, which nobody can get before C36's registry is built, a production node opens no connection and answers none.** So there the program starts, says that it is ready, and waits.

Claude drafted this record. **Its choices are Claude's defaults. The project owner has decided one of them,** the list of ciphers in rule 2.

## Decision

1. **The libraries are rustls and quinn-proto.** *Built.*
   - rustls is 0.24.0-dev.4, unmodified and pinned exactly. **It is a pre-release.** Its cryptography is `aspis-crypto`'s ([0069](0069-cryptography-libraries.md)), and nothing else's. `aspis-tls` joins the two: the hash, the key schedule, the hybrid group, the records and the seed. What only QUIC or a realm's certificates need, such as QUIC's packet keys and the composite signature, is in `aspis-quic`.
   - quinn-proto is 0.11.19, vendored in `third_party/quinn-proto` with changes: it runs without `std`, it takes a late answer (rule 3), and its memory has bounds (rule 9). `PATCHES.md` beside it names every change, and each later fix of upstream's that was taken or left out.
   - Neither needs `std` or an async runtime.
   - QUIC sends no datagram frames, and congestion control is NewReno, the simplest.
   - quinn stretches one fresh seed from the entropy service with a generator of its own, for the gaps in packet numbers and the like. No key but a token's comes from it.
2. **What TLS accepts is one choice of each kind.** *Built.*
   - TLS 1.3 alone. The key exchange is `X25519MLKEM768`, and the cipher ChaCha20-Poly1305 with SHA-256. QUIC itself fixes AES-128-GCM for a connection's first packets, whose keys are public.
   - The signature is the composite of ML-DSA-65 and RSA-3072 ([0020](0020-realm-certificate-authority.md), rule 1), with the private-use number **`0xFE10`** and an empty context, as in the draft `draft-ietf-tls-composite-mldsa-01` of 21 December 2026. When the draft becomes an RFC, its number replaces ours.
   - Both ends show a certificate, but for rule 6's first call. There are no session tickets, no resumption and no early data. The server name is the fixed `node.invalid`, and isn't sent.
   - **AES-128-GCM is listed last, and nothing uses it.** The project owner decided this on 2026-12-22. rustls refuses to run over QUIC unless its list has that cipher. Nothing selects it: a server passes it over, and a client ends the handshake if a server picks it. [0069](0069-cryptography-libraries.md), rule 6 says the same.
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
5. **One connection for each pair of nodes, with calls both ways.** *Built.*
   - **Each end says hello first:** the method `peer_hello`, alone on the end's first one-way stream, with one number. The number stands for all that the end holds of its peer. It is drawn at random when the end holds nothing, and dropped with the last connection that carried it.
   - A server says hello when it is connected, so after its verdict. A client says it when the server's has come. **A connection is confirmed at an end once the peer's hello is there,** and only then does that end send calls on it.
   - **If a second connection is confirmed, both ends keep the same one,** because they compare the same things. If the peer's number is a new one, the peer has lost what it held, and the new connection stays. If it is the same, the certificates decide that were shown on the two connections:
     1. the connection with the later certificate of the node with the lower ID;
     2. if those are equal, the one with the later certificate of the other node;
     3. if those are equal too, both dialed at once, and the one that the node with the lower ID opened stays, or the first of two by one node.

     Of two certificates, the later one has the later first date, then the later last date, then the higher serial number. So both ends agree also when the dates are equal. Neither end uses the moment at which it saw something, since the two see it seconds apart.
   - **A connection keeps the certificates that it began with** (RFC 9001, section 4.4). So a node with a new certificate dials anew each peer that it needs, or that holds something of its, if their connection still shows an older one ([0095](0095-admission-enrollment-and-the-rpc-ca.md), rule 9, proposed). It does that with rule 8's limits, two peers at a time. If both nodes do so at once, each has the old connection and the other's, and closes its own as a third. The node with the greater ID then waits half as long again as the other, so that they don't meet for ever.
   - *Not settled:* **a node that moved to another network.** Only the end that dialed can take a connection along (RFC 9000, section 9). If the other end moves and dials anew, the rules above may keep the dead connection until its 30 seconds are over. C89 settles it, with the question whether a node dials by itself when its addresses change.
   - The other connection takes no new calls. It ends after 30 seconds without traffic, or is closed after 90.
   - **Sessions belong to the peer and not to a connection.** So they go on over the connection that takes over, and end when the last one does. A call belongs to the connection that it was sent on. If that is lost, the client hears `unreachable` when its request wasn't fully written, and `indeterminate` when it was.
   - **Export numbers are the peer's too,** over every connection to it. They are drawn at random and never used again while the peer's connections live.
   - The first call to a node connects. It waits for at most 10 seconds, or until its deadline if that is sooner.
   - A peer has at most two connections. A third takes the place of one that is leaving, once the peer has confirmed the one that stands, or is refused.
6. **Three ALPN names.**
   - `aspis-rpc/1` is for RPC. *Built.*
   - `aspis-enroll/1` is for a node's first call, before it has a certificate ([0095](0095-admission-enrollment-and-the-rpc-ca.md), rule 6, proposed). *Built, on the host.* Only the server shows certificates: its own, its CA's and the root's. The connection has one stream with one call, and no hello. Whatever else comes on it ends it with the code 0x13. A request has at most 32 KiB, and an answer 192 KiB.
   - `aspis-time/1` is for the first question for the time (C34b). *Planned.*
   - **A client offers one name.** The name decides whether it is asked for a certificate, so a client that offers two is refused.
7. **Codes that close a connection:** 0x10, another connection stays; 0x11, a certificate isn't in force; 0x12, no place; 0x13, a rule was broken. *Built.* The six codes that reset a stream are the [call-language note's](../design/call-language.md#quic-resets).
8. **What a stranger can use up is small.** *Built.*
   - A first packet from an address without a valid token gets a Retry, and nothing is kept for it.
   - At most 6 handshakes run at once: 2 that this node dialed and 4 that came. Of those 4, one is for strangers, and 3 are for known nodes: those that the locator has at the address that the handshake comes from. One address has one handshake at a time, and begins one every 2 seconds. So does one known node, wherever it comes from. All strangers together have one, and begin one every 2 seconds.
   - *With IPv4, planned for C89:* there an address counts together with its port, since many nodes can share one address behind a router. The totals stay ([0089](0089-node-networking.md), rule 19, proposed).
   - *Several addresses of one node, planned for C89:* **they are one attempt, with one of the 2 places for dialing.** The next address is tried a second after the last try began, whatever came back, unless a handshake is finished. Up to 4 tries of an attempt run at once. If a fifth begins, a direct one ends, first one that heard nothing. The first that is finished wins. Today a try that got one packet holds its place for 60 seconds, and the next address waits.
   - *With a tunnel, planned for C90:* **handshakes that come through it have places of their own,** 2 for each hub, and one at a time for each inner address. They take none of the 4 above, and an inner address, which anybody can work out, makes no node known. A node may have one handshake there and one directly at the same time. A first call through the tunnel (rule 6) has one of these places ([0102](0102-a-tunnel-to-the-realm.md), rules 5 and 6, proposed).
   - **These places cost memory,** and rule 9's heap has little to spare. C89 and C90 measure it again, and enlarge the heap or take fewer.
   - **A place is a node's and not an address's,** so a bad node with many addresses has one place. **When the tree refuses a node that was let in, the locator no longer counts it as known.** A node whose handshake is refused keeps what it had, because anybody can show an old certificate of a good node.
   - **Over these limits the node is silent,** so the client asks again by itself.
   - One signature is asked for at a time.
   - Questions that follow each other with nothing from the peer in between have 20 seconds together, since the peer gives up after 30 seconds of silence. A handshake has 60 seconds. At the end that dialed, that includes the peer's hello. A server waits 10 seconds for the client's.
   - A handshake message has at most 4 KiB, a chain of certificates at most 9 of them, and all handshake octets of an end 32 KiB.
   - **A first call (rule 6) has the strangers' one place** until it is over. A known node gives up its own place for it. After the handshake the request must be whole within 10 seconds, and all is over after 60. At the end that makes the call, it takes one of the 2 places for dialing.
   - **A stranger with a real address can keep the one open place busy.** Known peers and the node's own dialing go on. So a node that this one has never met, and that nobody configured, may have to wait for as long as that goes on, or be dialed from here.
   - **With IPv4 that is also true of every node behind a translator,** each time that it dials another node directly. It comes from the router's address, which isn't among its own, so the locator doesn't know it (rule 10), and it is a stranger until its certificate was seen. One hostile machine on the internet can shut all of them out on that way. **The remedy is the tunnel,** where they have places. Between C89 and C90 there is none. A token that a node gives a peer after a good handshake, and that opens a known place from any address, would be another. It isn't planned, and [D177](../design/design-backlog.md#m6-a-console-you-can-log-in-to) has it.
9. **The limits of a connection.** *Built. None is part of the protocol, and each is one constant.*

   | Limit | Value |
   |---|---|
   | Peers, connections | 8, 10 |
   | Streams that a peer may have open | 32 in both directions, 8 in one |
   | Octets sent and not yet read | 64 KiB for a stream, 128 KiB for a connection |
   | Octets kept until the peer has them | 128 KiB |
   | Idle timeout | 30 s |
   | Keep-alive | Every 10 s, while something is held of the peer, or a call to it or from it is under way |
   | A datagram's payload | 1,200 octets, then probed up to 1,452 |
   | Packets remembered until the peer has them | For each of QUIC's three packet number spaces, 128 that ask for an acknowledgment and the last 64 that don't. At 128, only probes are sent |
   | Pieces of streams, for a connection | 512 after neighbors are joined, and 32 KiB that only small pieces keep alive. Over it, the connection ends |
   | After an attempt to connect fails | 1 s, doubling to 60 s. With C89 an attempt fails when all addresses have, and the wait ends when the node's own addresses change or a tunnel comes up |

   - **The bound on pieces counts all of a connection's streams together.** quinn counts each stream alone, so that one peer could make a connection keep 5.8 MiB. Now the most that was measured is 0.5 MiB. A peer that means well makes about 55 gaps when it loses every other packet of a full window.
   - **The bound on remembered packets is ours too.** quinn bounds the octets that are on their way, and not how many packets they are in. A peer that acknowledged nothing could fill the heap, even a stranger during its handshake.
   - **The heap has 11 MiB. With every limit full at once, a quarter of it is still free.** A test runs the whole engine that way, with every call, session and long message of rules 11 and 14, and a first call that holds all it may, and counts what the allocator takes for each piece, not only what was asked for. That is 7.8 MiB. 10 MiB wouldn't do. In QEMU, one peer that means well took 0.4 MiB.
   - An idle timeout of 30 seconds is shorter than the 38 for which a dead router can go unnoticed ([0089](0089-node-networking.md), Consequences). So the connection ends, and the next address is tried.
10. **The port is UDP 51515,** for what a node dials too, so where a peer comes from is where it can be dialed. *Built in the engine. The IP server's table has the same number.* Behind an address translator that holds only while the connection stands. So with IPv4 the locator keeps where a peer came from only if the peer lists that address itself, or it lies on a link of ours.
11. **Long messages.** *Built.* A message's body has at most 256 KiB between nodes. One of more than 952 octets, which is what fits in a message on one node, is long.
    - An end sends one long message at a time on a connection, and a receiver has one place for each peer, so that messages can't block each other. Short ones pass by.
    - A long message that isn't complete 30 seconds after it got the place is given up. So is a long answer that its peer hasn't taken 30 seconds after a worker brought it. The worker is free then, so a peer that never reads can't keep it.
    - A peer has at most 2 long requests that aren't answered. A long request needs a free worker (rule 12), since it doesn't wait in memory. Without one its caller gets `overloaded`.
12. **The network server's threads that serve client calls are active.** *Built.* [0051](0051-scheduling-timers-and-deadlines.md), rule 3 has them passive unless a later record says why they can't be. **They can't:** a passive server answers without waiting for an event, and a call to another node waits for the network. A thread that ran on the caller's time would hold it for as long as another node wants. So the engine has a scheduling context of its own, and keeps the client's reply object until the answer comes. The limits on calls for each peer and each client stand in for the donated time.
    - **Four workers call this node's managers,** since a manager may let its caller wait. At most one of them has a stranger's request. One peer has at most 2 of them, and so have this node's own clients together. Up to 16 short requests of a peer wait for one.
    - **The program has eight threads,** each with a scheduling context of its own. All are on core 2, counted round on a node with fewer cores, which is the IP server's only if there is one core.

      | Thread | What it does | Its share |
      |---|---|---|
      | Main | Serves `aspis.rpc.peers/1`. Its group `first_call` is for `node-identity` alone, which makes a node's first call through it. The program serves the group once it has the memory for such long messages, with C36's program | 1 ms in 100 |
      | Engine | QUIC, TLS and the calls | 5 ms in 50 |
      | Network | Calls the IP server, and is the only one that does | 1 ms in 50 |
      | Asker | Asks the entropy service and the time service, and later the key service and the tree. It fetches random octets before the engine needs them | 1 ms in 100 |
      | Four workers | Call this node's managers | 1 ms in 200 each |

      Together that is 16% of the core. **A node with one core leaves the network server out,** and its log says so (`fewest_cores`, [0073](0073-the-root-server-and-the-boot-manifest.md), rule 2). There, production's other entries take 51.9% beside the root server's 32%. With this server it would be 99.9%, and the key service still needs 8%. A test build's root server takes 2% more, for its monitor, and has no room either. The project owner decided on 2026-12-22 that the full system may need two cores or more. A smaller system, such as the boot test's between two nodes, runs it on one.
    - **The network thread is there because a call of the IP server's may take seconds** ([0089](0089-node-networking.md), rule 18), and QUIC's timers can't wait. Datagrams go between it and the engine through two rings in memory, each with 32 places. One that finds the ring to the IP server full is dropped and counted, and QUIC sends it again. One from the network stays with the IP server until there is a place.
    - **The threads wake each other with eventcounts.** An advance is never lost, and never waits. The engine's is bound to its thread, so an advance ends its receive ([0053](0053-eventcounts.md), rule 5). The asker and each worker have no endpoint, and wait on an eventcount of their own. The network thread waits on a wait set, for the engine and for the IP server (rule 4 there).
    - **An IP server that is stuck costs time, and nothing else.** When a call to it gets no answer in 30 seconds, the network thread opens its flow again on the session that it has. It binds another only once that one has ended, since the IP server gives it 4 at most, and one that doesn't answer hears of no close.
    - **The heap has an arena for each thread,** and the engine's has the 11 MiB of rule 9. Any thread may free what another one made: the block goes to a list of its owner's, which has no lock. So a thread with little time never holds up the engine.
    - **After a restore of the node, or with no fresh random octets left, the engine forgets every connection** and sends nothing. Another copy of the machine may be talking to that peer, and an octet that is used twice breaks the encryption. It looks after each receive, before each datagram and whenever it draws octets. If they run out in the middle of a turn, the turn goes on without them, and nothing that it made leaves the node.
    - **The engine waits for nobody.** Whatever may wait goes to a worker as a numbered job, whose result may come late or never.
    - **A session is closed when its manager says so.** If the manager doesn't answer, the session is kept and closed again after 1 second, and then each time after twice as long, up to 60 seconds. One worker at most does that. When more than 64 wait, the one that was tried most often is given up.
13. **Remote sessions.** *Built.*
    - RPC session 0 is `aspis.rpc.node/1`, with one method that forwards a bind. A client asks its own network server for a node through `aspis.rpc.peers/1`, which gives it a bind capability for that node.
    - A session is remote because of the grant that it was bound through. Before a session leaves its node, its manager is told with `session_exported` (`0xFF09`), so that it keeps answers for the full time ([0071](0071-the-call-runtime.md), rule 4). A manager that doesn't know the method can't have its sessions exported. All the sessions of one message have 2 seconds together for this.
    - **Each peer has a `remote` grant of its own at each manager that peers may reach,** so the manager's own limits keep one peer from using up what the others need. The boot manifest marks these grants ([0073](0073-the-root-server-and-the-boot-manifest.md), rule 2). *Built.* **In production peers may reach no manager yet.** Each manager's chunk adds its own, with limits for peers.
    - **Requests and answers may carry sessions, up to three.** One of this node's becomes an export. One that the peer gave goes back as its own export, and the peer makes a new badge of it for whoever gets it. One of a third node's becomes an export as well, so its calls go through this node. A bind capability, and every object of the kernel's, stay where they are: the call gets `capability_not_remotable`. It is `unreachable` for a request, which wasn't sent, and `failed` for an answer, since the method ran.
    - **A badge has one owner, who closes it.** A session that a client passes is its own until the call has run. Then it is the peer's, which gives it back with `export_release`, and this node closes it at its manager. If nothing ran, this node only deletes its copy.
    - **Both ends count how often a session was sent,** and leave out a request that ran nothing. When the end of a call isn't known, the session stays until no repeat can come, and is then closed. The peer is told with `export_ended`.
    - **A session that a client has passed on doesn't end with that client.** When the client ends before the answer is there, the session stays until it is known that the call ran nothing, or until the call's time is over and the peer hasn't used it.
    - **A cancel goes along a chain.** When a peer gives up a call on a third node's session, this node gives up its own call there.
    - **A peer's request ID says nothing by itself.** It counts for the session or the interface that the request is for. An answer brings the same sessions as an earlier one only if the manager marked it as `replayed`. A request that comes again while a worker still has it gets `overloaded`, as [0071](0071-the-call-runtime.md), rule 3 has it at a manager.
    - Exports and imports are counted for each peer: at most 128 of each on a node and 32 for one peer or client, with 8 kept free for each peer. They end with the peer's last connection.
    - **What a network server reads.** It passes a body on as it came, and reads these octets alone: the outcome in an error, since a call that ran nothing leaves its sessions with the client; the first 12 octets of an answer that opens a stream, since it has to close that stream (rule 16); and the bodies of its own interface and of the methods between network servers. It decodes nothing else. This refines [0064](0064-the-call-header-and-wire-encoding.md), rule 13.
14. **Deadlines and repeats.** *Built.*
    - A call takes the time that is left along with it, less the round trip ([0071](0071-the-call-runtime.md), rule 7). A call without a deadline gets 30 seconds. The node with the manager lets no call run for longer than 60.
    - **A repeat gets no new time.** The client's network server remembers each request ID until its deadline, or for 60 seconds after the first sending when there is none: 16 for each client's grant. So a repeat of a call without a deadline has what is left of the first one's time.
    - **No repeat is sent more than 60 seconds after the first sending, if that may have run,** whatever deadline the client gave. The other node ran the call for 60 seconds at most, and its manager has forgotten the ID a second later, so the method would run twice. The client gets `indeterminate`.
    - A repeat that comes while the first is under way waits for the same answer, and nothing is sent twice.
    - A repeat names the sessions that the first one passed, even if they have ended since. The manager answers from what it kept, and looks at none of them.
    - **An ID isn't sent again after `indeterminate`.** The network server never does it by itself, and a client's runtime doesn't either.
    - An ID that begins with `SPWN` doesn't leave its node, since the first processes of every node have the same ones. The call is `unreachable`.
    - A client may have 8 calls waiting, and all clients 32. At most 16 of them wait for one node, so one that answers nothing leaves places for the others. A peer that gives up 100 running calls within 10 seconds loses its connection.
15. **The program is `network-server`.** *Built, but for the parts below.* Every production image has it, after the IP server. It isn't started without that one.
    - **It says that it is ready before it has a certificate, a key, a date or an address,** and then reports that it waits for an identity. In QEMU it is ready 4 to 5 seconds after its start. It has 30.
    - It is never debugged and never dumped, because it holds every connection's keys.
    - It never borrows memory. A run has 3,840 pages, and had used 3,608 when it was ready.
    - Its restart class is restart, and it isn't critical ([0082](0082-supervision-of-system-servers.md), rule 2). When it ends, the root server starts it again, within the bound of rule 1 there. *Planned (C29):* a liveness check, and a goodbye to its peers when it is stopped. Until then nothing notices a network server that hangs, a shutdown stops it without asking, and a peer notices its end after 30 seconds of silence.
    - *Planned:* if it crashes, its memory is copied, encrypted ([0098](0098-encrypted-copies-of-crashed-servers.md), proposed).
    - *Planned:* a certificate and the key service's signatures in production, with C36. In a test build the asker signs with a key from the test's files. `cargo xtask check-production` refuses an image that holds any part of a test identity.
16. **Left to C29b,** which comes before the first user of each: server streams between nodes, resumption, and page faults across nodes ([0057](0057-memory-objects-and-the-pager-protocol.md), rule 9). *Planned.* Until then a method that opens a stream, or passes a memory object, answers `capability_not_remotable`, and the network server at the manager closes the stream first. *Built.* A session that is passed on to a third node goes through the node in between. A direct way, early data and content hashes have no chunk yet. *Open.*
17. **Tests.**
    - *Built:* every rule marked built has tests on the host. Two engines meet over a network that loses, delays, repeats and reorders packets, with verdicts that take up to 5 seconds and with restarts: 2,000 seeded runs for each change and 40,000 nightly with a stand-in for TLS, and a few dozen with the real one. In the end both must have the same one connection, and nothing that both had confirmed may be lost without a cause. `aspis-quic` also meets the unmodified quinn-proto. The fuzz targets are `quic-datagram`, `quic-handshake`, `rpc-frame`, `rpc-translate` and `rpc-peer`.
    - *Built, for calls:* two nodes with clients and managers that bind, call, repeat, give up, pass sessions and end, over connections that are lost, 2,000 seeded runs for each change and 20,000 nightly. In every eighth run, clients wait for up to 65 seconds before they ask again. No request runs twice, no answer goes to another caller, and in the end neither node holds anything. Beside them are single cases of chains over three nodes, of one and two peers that keep no rule, and of whole network servers over a stand-in for the kernel. `rpc-peer` gives one node a peer with a good certificate that does whatever the input says.
    - *Built, for certificates that change and for first calls:* two engines, of which one or both get new certificates, once or several times, and a node that joins, over the same kind of network, 200 seeded runs of each for a change and 10 times as many nightly. In the end both ends keep the same one connection, with the newest certificates.
    - *Owed:* each target's CPU-hour and coverage review ([0068](0068-the-fuzzing-and-differential-testing-gate.md), rule 5).
    - *Built, in QEMU:* the boot test `rpc-call`. The node's peer is `tools/rpc-peer`, which runs the same engine in a program beside QEMU. A client on each side binds the other's manager and calls it 20 times, passes a session that is called from the other side, sends 64 KiB and gets them back, and is refused once its places for kept answers are full. The peer passes its session only when the guest's was called back, since each manager has one thread and would otherwise wait for the other. In the end both ends have the same one connection, each manager has run each request once, and nothing is left. Each change runs it on 4 cores, and the nightly on 1 core, and on 4 and 8 cores of the second configuration ([0036](0036-qemu-configuration-and-test-builds.md), rule 5).
    - *Planned:* a hostile peer in QEMU, a connection that the peer opens, restarts of either end and of the IP server, and a restore.
    - **Not tested against any other TLS library.** No other one has our signature's number.

## Consequences

- **The handshake costs a second run of its key exchange for each question.** In return, nothing on the node waits for the key service, and rustls isn't patched. A new version of rustls that draws its randomness in another order would still work. One whose runs can't be repeated wouldn't, and a test would say so.
- **One handshake runs at a time in a process,** since rustls takes its randomness through a static. The engine has one thread, so nothing waits for this. Tests take turns.
- **ASPIS carries a changed quinn-proto,** and has to move the changes to each new version. The tests against the unmodified one show that the two still understand each other.
- **An approved node can still do harm within its limits:** it can end its own connections, keep its own places busy, and hold 2 of the 4 workers for as long as a manager lets a call wait, or for 30 seconds with long answers that it doesn't read. Three such nodes together can keep the three places for known nodes busy, until the tree revokes them. The node's own dialing goes on, with 2 places in which the nodes that it wants take turns. Which node may call what is C39's to decide.
- **[0051](0051-scheduling-timers-and-deadlines.md), rule 3 gets a pointer to rule 12.** With the calls changed [0064](0064-the-call-header-and-wire-encoding.md), rule 8 and [0079](0079-base-discovery-and-enumeration.md) (`session_exported`), [0070](0070-the-object-id-format.md), rule 5 (two numbers), [0071](0071-the-call-runtime.md), rules 4 and 5, and [0072](0072-the-bind-interface-and-bootstrap-binding.md), rules 5 and 6. With the program changed [0073](0073-the-root-server-and-the-boot-manifest.md), rule 2 (the mark `remote`), [0082](0082-supervision-of-system-servers.md), rule 2 (its class) and [0036](0036-qemu-configuration-and-test-builds.md), rule 5 (its boot tests).
- **A certificate that isn't later than the one before it doesn't come into use** while a connection with that earlier one stands. If the peer renews in the meantime, its new connection can lose as well, and it dials again about every 30 seconds until the old connection ends. The CA has to give each certificate a later first date ([0095](0095-admission-enrollment-and-the-rpc-ca.md), Consequences).
- **A manager learns late that nobody has a session any more,** in three cases. A call whose client gave it up isn't answered to anybody, so a session that it carried stays at its manager until that client ends. And a session that can't be told from one that arrived stays until no repeat can come. A manager that answers no close keeps its sessions until it does.
- **A manager's end is told, and a manager's word isn't.** When a manager ends a session that is exported, the other node hears it with the next call on it ([L07](../design/call-language.md#l07-sessions-across-reconnection)).
- **What it takes in QEMU.** These numbers come from ten runs of `rpc-call` in the emulator on one laptop, with other work on it. **An emulator is many times slower than a core, so they say little about hardware.** They show which limits have room. There is no clear difference between 1, 4 and 8 cores.

  | What | Measured | The limit |
  |---|---|---|
  | A handshake that this node dials, with one signature, one date and one look at the tree | 1.8 to 4.0 s. The engine works 62 to 89 ms of that | 60 s |
  | Its datagrams | 24 to 26 out, 37 to 39 in | |
  | A signature, on the asker in the test | 0.21 to 0.59 s | 20 s for questions in a row |
  | A bind, with the connection | 2.4 to 4.9 s | 10 s for the connection |
  | A call: the median of a run, and its longest, which carries 64 KiB both ways | 0.24 to 0.44 s, 0.8 to 2.2 s | 30 s |
  | The smoothed round trip: at the end of a run, and its most, after long messages | 0.24 to 0.40 s, 0.6 to 1.8 s | |
  | Telling a manager that a session leaves the node | 0.6 to 2.4 ms | 2 s |
  | How long a job waited for a worker, at most | 0.23 s | |
  | Stacks: engine, network thread, worker | 148, 41 and 24 KiB | 256, 64 and 64 KiB |
  | Places taken in the ring to the IP server, at most | 21 to 32 | 32 |

  - **An ordinary call takes one round trip, and most of that is the IP server's.** Twice the share for the network thread, or for the workers, made no call clearly faster ([0089](0089-node-networking.md), Consequences).
  - **Four handshakes at once** would take the engine under 4 seconds of its share. That is computed, and not tried.
- **These numbers are guesses still:** the four workers, since one peer may have only 2 of them; the times after which a client that found no place tries again, since none had to; the main thread's stack and the production asker's, which nobody has measured; and every share on hardware.
- **Still open:** how long a handshake takes on hardware, and how much of a core the server needs there (MH); what a session's life across a long break is; and more than 256 KiB in a message.

## References

- [RFC 9846, TLS 1.3](https://www.rfc-editor.org/info/rfc9846), which replaces RFC 8446
- [RFC 9000, QUIC](https://www.rfc-editor.org/info/rfc9000), and [RFC 9001, TLS in QUIC](https://www.rfc-editor.org/info/rfc9001)
- [`draft-ietf-tls-composite-mldsa-01`](https://datatracker.ietf.org/doc/draft-ietf-tls-composite-mldsa/01/), a draft of 21 December 2026
- [rustls](https://github.com/rustls/rustls) and [quinn](https://github.com/quinn-rs/quinn)
- [RUSTSEC-2026-0285](https://rustsec.org/advisories/RUSTSEC-2026-0285.html), handshake messages across a change of keys
- [The call-language specification](../design/call-language.md), for frames, translation, resets and deadlines
