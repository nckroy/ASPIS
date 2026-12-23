<!-- SPDX-FileCopyrightText: 2026 Nicole Roy -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# 0089. Node networking

- **Status:** Proposed
- **Date:** 2026-12-22

## Context

Nodes talk over IPv6 and UDP ([0004](0004-network-transparency-and-failure.md), rule 1; [0020](0020-realm-certificate-authority.md), rule 3). No record says how a node gets an address, finds its neighbors, or turns another node's ID into an address. Nor does one say which server owns the network card. The [design backlog](../design/design-backlog.md#m4-a-founding-node-with-an-identity) asks this in D64 and in part of D66. C75 builds the answer ([build plan](../design/build-plan.md)), and the secure transport (C29) is its first user.

**Terms.** ICMPv6 is the Internet Control Message Protocol for IPv6. A MAC (media access control) address is a network card's own address. ND is neighbor discovery, by which nodes on one link find each other's cards and their routers. An RA is a router advertisement, in which a router announces itself and the link's prefixes. SLAAC is stateless address autoconfiguration: a node makes its own address inside an announced prefix. DAD is duplicate address detection. DHCPv6 is the Dynamic Host Configuration Protocol for IPv6, by which a server hands out addresses. MLD is Multicast Listener Discovery, by which a node says which multicast groups it wants. The MTU is a link's maximum transmission unit. DNS is the Domain Name System.

Accepted records settle these points:

- Each node runs a network server that holds proxy endpoints for remote objects. An object ID's authority is the first hint of where it lives ([0004](0004-network-transparency-and-failure.md), rule 5).
- Nothing may need randomness before the entropy gate opens ([0021](0021-entropy-before-keys.md), rule 3), and node networking does.
- A kernel argument never grants authority ([0073](0073-the-root-server-and-the-boot-manifest.md), rule 10).
- A parser at a trust boundary is fuzzed, and forbids `unsafe` ([0068](0068-the-fuzzing-and-differential-testing-gate.md), rules 1 and 2).

**The packet library.** The obvious candidate is `smoltcp` 0.14.0, a `no_std` IP stack in Rust. Its source was read for this record, and nothing of it was run. It does six things that don't fit:

| # | What `smoltcp` 0.14.0 does | What that means for a node |
|---|---|---|
| 1 | A datagram whose neighbor isn't known, or that has no route, stays at the head of its socket's queue | One dead peer delays every peer, since C29 has one socket for all nodes |
| 2 | It drops every packet from `::` | It never answers another node's DAD, so two nodes can use one address |
| 3 | It stores a neighbor's card from any solicitation, and from advertisements that nobody asked for | Anyone on the link can fill or poison the table |
| 4 | It keeps one second of silence between solicitations, for all neighbors together | One unknown neighbor delays the others |
| 5 | It accepts a packet from the wire that is addressed to `::1` | Loopback traffic must never come from outside |
| 6 | Its SLAAC code panics on a prefix length over 128, and the fix wasn't merged | One forged packet stops the server |

The other options were to wrap `smoltcp` and patch its core, or to take another stack. After patches for 1 to 5, what would be left in use is a codec for a few kinds of message. So this record has ASPIS write that part itself (rule 2).

**What is built, and what isn't.** Rule 1's table and rules 2 to 5, 7, 8 and 12 to 16 are built, in the library `crates/net` (`aspis-net`), in the interface and in the settings' grammar. They are tested on the host. **The DHCPv6 client of rule 3 is one of them:** it has never talked to a real server. Conversations recorded with two real servers, a server in rule 11's link peer and the boots with it are still to come.

**The logic of rule 1's server is built too, and tested on the host only:** `crates/ip-server` (`aspis-ip-server`), with the driver's side and the worker's loop (rule 18) and the clients' side (rule 15). No program holds it yet. The rest waits for C20b's network driver and for the running system:

- **the program,** which maps the memory, reads the settings and writes the log, with its entry in the boot manifest, its restart class (rule 9) and the page that keeps rule 4's secret;
- **the link peer and the boots** of rule 11. Nothing here has run on ASPIS or met a real network;
- **the network server** (C29), which uses all of this and is itself not built.

Claude drafted this record. **The project owner decided two things in it,** on 2026-12-22: DHCPv6 is added now (rule 3), and a node's address looks random, stays the same on one network and differs on another (rule 4). **Every other choice is Claude's default.** One question is still open: whether a node should ask for a DHCPv6 address also where it can make its own (rule 3). Another answer would change one function and one line of the code.

## Decision

1. **A separate IP server owns the network card's session,** one on each node. It isn't the network server, so a fault in packet parsing can't reach session keys. It serves UDP through `aspis.net.udp/1` (rule 15).
   - **A client gets one flow,** by a bind grant, and nothing without one. A flow is a local port and the remote addresses it may use.
   - **The grant's role picks a flow from a fixed table** in the server's code, `aspis_net::policy`. A session with no role, or with one that has no row, opens nothing. The table is code because a kernel argument can replace a setting. Kernel arguments never change it.
   - A production build has one row: role 1, the node's network server, which may talk to any unicast address. Its port, 51515, stands in for the one that C29 chooses. Two more rows, for tests, exist only with the cargo feature `test-flows`.
   - Port 0 is never sent to or heard from.
   - **The server itself uses port 546,** as a DHCPv6 client (rule 3). No flow can have that port, or a DHCPv6 server's 547: the code doesn't compile with either.
2. **The packet code is ASPIS's own:** a small library with no heap and no unsafe code, tested on the host. Time and randomness are arguments, so every run can be repeated. `smoltcp` is used only as an oracle in the fuzz workspace.
   - **It understands** IPv6 over Ethernet, UDP, echo requests, ND, MLD queries, and DHCPv6's Advertise and Reply. It sends UDP, echo replies, ND, version 2 MLD reports, and DHCPv6's Solicit, Request, Renew, Rebind, Decline and Information-request.
   - **It checks a frame in one fixed order:** Ethernet, the IPv6 header, extension headers, the checksum, the source, then the message. The first failure drops the frame and adds one to that reason's counter. A dropped frame is never answered.
   - **It sends no ICMPv6 errors, never fragments or reassembles, and stores a neighbor only for traffic of our own** (rule 13). So nobody can use a node to reflect traffic or to scan it. It ignores redirects and Packet Too Big.
   - **At most 4 extension headers and 256 octets of them** are walked over: hop-by-hop and destination options only. A fragment, a routing header or anything unknown drops the packet.
   - A packet from the wire to or from `::1`, from a multicast address, from an IPv4 address in IPv6's form or from one of our own addresses is dropped. So is a UDP packet with no checksum, or one to a multicast group. One exception: an advertisement may come from our own address, because that is how another owner of it speaks (rule 12).
   - **An ND option that is wrong in itself is skipped,** and the rest of the message counts: a prefix of 129 bits, say. An option of length 0, one that runs past the message's end, or a 33rd option drops the message.
   - **Limits on what it says:** 20 answers to solicitations in a second, of which 4 are only for DAD probes, 10 echo replies in a second, and 20 DHCPv6 messages in 20 seconds. In a minute it logs at most 10 lines about the network and 10 about its driver. Counters say the rest.
3. **A node's addresses** come from four sources, and DAD checks each before it is used (rule 12):
   - a link-local address, always, so that two nodes with no router can talk;
   - SLAAC, in each announced prefix of 64 bits, up to 6;
   - one fixed address, from the settings (rule 16);
   - one address from a DHCPv6 server (RFC 9915), while a router says that the network has one and gives no prefix for self-made addresses, and no fixed address is in use. It is used last when several fit (rule 14).

   **DHCPv6 is a client's smallest part:** Solicit, Request, Renew, Rebind and Decline for the address, and Information-request for name servers alone.
   - **When it asks.** An RA's M flag says that the network hands addresses out, and its O flag that a server has only other settings. Each router with M is looked at alone, so a prefix that somebody made up in another router's name can't stop the search. Where the node makes its own address, or a router sets only O, it asks for name servers alone, and only if no router named one. This order tells the network least (RFC 7844, section 4).
   - **Never beside a fixed address.** While that is in use or being checked, no lease is looked for. One that is there goes once the fixed address is in use. So a server can do nothing to a node that an operator gave an address. If another node has the fixed address, a lease can help out for the 10 minutes until it is tried again.
   - **What hears an answer.** Only our link-local address, and only while a question is open. One is open at a time.
   - **Which server.** The best offer in the first wait, which is just over a second. After a failure the node rests for 10 seconds, and twice as long each time, up to 10 minutes. Its server then comes last, for 10 minutes from the end of that rest. **Failures are:** an offer that led to nothing, an address that another node has, and a lease that ended before it was in use for 10 minutes. An offer counts for 10 seconds.
   - **What a server says of time is held to a range.** Its own server is asked again after 30 seconds to 12 hours, and every server after at most 24 hours. A lease ends at most 7 days after the last answer. While no server answers, the node asks at least about once an hour.
   - **What a renewal changes.** Our address goes on if the answer has it. If the answer has only another one, that takes its place at once, and is checked before it is used. If the server has forgotten us, the address stays in use while the node asks for it again. If the server takes it back, it ends. Name servers follow the last answer of the server that gave them, so they go when it names none.
   - **A server's word is never trusted, but nobody can check it.** A server that lies costs a node on such a network its working address for as long as it answers, and for at most 7 days after its last answer.
   - **A lease must not hide a peer.** A liar can grant the address of a peer in another network, where DAD finds nobody. The node would then take that peer's address for its own. So no server may give an address of ours, the fixed gateway's, a name server's, or one that a datagram waits for. And when a client sends to the leased address while the node has another one that isn't link-local, the lease goes, the datagram goes out, and no server can give that address again until the link goes down. A datagram that answers a stranger (rule 13) doesn't end it.
   - **If no server gives an address for about 15 seconds,** the node logs once that it needs a fixed one. It needs one, too, on a network that lets only handed-out addresses through and still announces a prefix for self-made ones.

   There are no temporary addresses.
4. **An address's last 64 bits follow RFC 7217:** the end of SHA3-256 over a label, a secret, the prefix, the card's number and a count of collisions. One network always gives a node the same address. Another network gives one that nobody can link to the first.
   - **The secret** is 32 octets that come from the entropy service, after the gate. The server asks for 32 octets once, when it starts. It makes the secret and all its other random octets from them with SHA3-256, so a slow entropy service can't hold the network up later. **The secret is kept across a restart of the server,** with the last 8 counts of collisions and a checksum, in a page that outlives the process. If the checksum is wrong, the server makes a new one.
   - **A node's name for DHCPv6 servers,** its DUID, comes from the same secret, with a label of its own. It is the same on one network and different on another, and never holds the card's address. The network that it was made for is kept in the same page. That is the lowest on-link prefix of the routers with M, or else the lowest of their cards. If that network isn't there at a start, the first question waits up to 4 seconds for it, from the time when a router first said M.
   - **A node that is moved while its link stays up starts over.** A switch can put it into another network, for instance. When the last router of the old network has failed its tries, another router has answered, and no router announces a prefix around the leased address, then the lease, its name servers and the DUID go. So the new network hears neither the old address nor the old name. An RA alone never does this, since anybody can forge one.
   - **A DHCPv6 server picks the address that it gives, not the node.** It also keeps a record of the node. And the operators of a network can still know the node by its card's own address, which is in every frame.
   - Until C25 can store the secret, it lasts for one boot. After a reboot the node has new addresses, and a new name for DHCPv6 servers.
5. **A locator turns a node's authority into addresses to try.** It is a library in the network server's process, `aspis_net::locator`, and not a service.
   - Its sources are where that node last proved itself, then configured entries. C36's registry can become a third.
   - It gives at most 4 addresses, best first. One that failed goes last for 10 minutes. "Nothing is known" is an answer of its own, apart from "can't be reached".
   - It holds 64 nodes with 4 addresses each. A full table gives up what proved itself longest ago, and never a configured entry.
   - **An address is only a hint.** The certificate says who is there, never the address. `proved` may be called only after the peer's certificate was checked. That is C29's duty.
   - It also says which nodes have been at an address, or are configured there. The network server keeps places for the handshakes of such nodes ([0093](0093-the-secure-rpc-transport.md), rule 8, proposed). A node that is refused after it was let in loses that until it proves itself again.
6. **Addresses never go into the authorization tree.** Only the realm's enrolled nodes may read the registry's list of them, which C36 builds.
7. **Packets start at 1,200 octets of UDP payload and are never fragmented.** That is QUIC's own minimum. QUIC then probes for more by itself (RFC 9000, section 14.3). Every link that IPv6 works on carries 1,232, and Ethernet 1,452. A link whose MTU is under 1,280 is refused, with a log line.
8. **No DNS resolver in M4.** The node shows up to 3 servers in the interface: those from DHCPv6 first (RFC 8106, section 5.3.1), then those that routers announce. The last place is a router's if one named any, so a lying DHCPv6 server can't push every honest one out. No answer from DNS is ever trusted: like any address, it is a hint.
9. **The IP server's restart class is restart** ([0082](0082-supervision-of-system-servers.md), rule 1). **It isn't critical.** A node is useful without a network, and a restart loses only datagrams. The next run has the same addresses, and checks them again before it uses them.
10. **Reaching a node behind an address translator isn't in M4.** [D170](../design/design-backlog.md#m9-federation-and-extension) owns it. Until then, two nodes must share a link or have addresses that reach each other.
11. **Tests.**
    - **On the host:** each kind of message, a table of bad frames that names the counter each must raise, and cases by hand. A seeded model has two nodes, two routers, two other hosts and an attacker on a link that loses, delays, repeats and reorders frames. In half of the seeds a switch filters multicast, and gives a node only the groups that it reported. In a third of the seeds a router sets M, with one or two honest DHCPv6 servers beside it, and in a third it sets O. The attacker can also be a DHCPv6 server that lies. The model runs 2,000 seeds for each change and 40,000 nightly. What takes hours or days, such as a lease's end, is a case by hand.
    - **Three fuzz targets.** `net-frame` reads one frame, with `smoltcp`'s codec as its oracle and a list of the six known differences. `net-stack` drives the whole stack and checks what the model checks. `net-dhcp` reads one message of a DHCPv6 server, against a second reader that shares no code with the first. Prefix lengths over 128 are regression seeds. The settings' parser is held to its grammar's vectors, and has no fuzz target yet. It needs one before the server reads settings.
    - **The server's logic, on the host:** it runs on `aspis-session`'s kernel for tests, with a driver that is as strict as the interface, with one that lies or hangs, and with one that ends at any of its calls. The driver itself counts how often its memory is touched. A seeded test runs whole lives of a server, with clients that ask for anything, bad frames and a cable that is pulled: 1,000 for each change and 20,000 nightly. After each event, every slot must be in one place.
    - **In QEMU, not built yet:** a link peer on the host's side that is a router, a neighbor and an attacker. It collides, drops and lies. One of its lies is an RA with a prefix length over 128. It also gets a small DHCPv6 server.
    - **Against real DHCPv6 servers, not built yet:** two servers by other people in a container, run by hand, whose answers are recorded and replayed on each change. **No test shows a real managed network,** with relays, filters and rules of its own.
    - **The gate isn't passed yet.** Each target still owes the CPU-hour and the coverage review that [0068](0068-the-fuzzing-and-differential-testing-gate.md), rule 5 asks for.
12. **Duplicates, claims and loops.** An address waits up to 1 second at random. Then one probe goes out, with a nonce (RFC 7527), and the address is in use if nobody objects within 1 second.
    - **A loop** is our own message, come back: a probe with our nonce, or an advertisement from our own card. It is counted and ignored.
    - **Another node's probe** for an address that we are still checking is a collision. For an address in use it is a question. It is answered, and takes nothing away.
    - **An advertisement from another card for an address of ours is a claim.** An address in use is defended once. A second claim within 10 seconds is a collision.
    - **After a collision,** an address of our own making starts again with the next count, and rests for 10 minutes after the third. A fixed address has no next one, so it rests at once. A leased one goes, its server is told with a Decline, and another is asked for after rule 3's rest, which is 10 minutes after the third. The other addresses stay. A fixed address that comes back takes the place of a lease (rule 3).
13. **Neighbors.** The table has 64 places, 4 of them for routers.
    - **Only our own traffic makes an entry,** and an RA that is accepted. A solicitation is answered without storing who sent it. What a neighbor says without being asked never moves traffic. At most, the neighbor is asked again.
    - **A client says which datagrams answer a stranger,** one whose address nobody has checked: the flag `unproved`. A stranger's address may be forged, so strangers come last everywhere. At most 8 of them are looked for at once, and they take places only from each other.
    - **There are three limits on solicitations, and none borrows from another:** 10 in a second for routers and other neighbors that have answered, 4 for routers that haven't, and 10 for the rest. So neither strangers nor routers that somebody makes up can take a probe from a live peer.
    - **In a full table, a neighbor that hasn't been used for 60 seconds makes room first,** then a stranger. Only a peer that we call takes the place of another one in use. So peers that have gone quiet never lock a new one out.
    - **A datagram that waits for a neighbor blocks nobody else.** It stays in its client's slot. At most 4 wait for one neighbor and 16 in all, 8 of them strangers'. The oldest of its kind makes room.
    - **All sessions share these bounds,** so one client's calls to dead peers could use up another's places. That does no harm while a production build has one flow. A second one must bring a share for each session, and the code doesn't compile before somebody looks at that.
    - A neighbor has 3 tries, 1 second apart. One that never answered is then unreachable for 3 seconds.
14. **Routers and routes.**
    - **Every router is proved.** It is asked when it is accepted, and again when it hasn't answered for 60 seconds. After 3 tries without an answer it is gone, and the node looks for others. A fixed gateway is never removed, only passed over.
    - **What an RA may set is held to a range.** A router counts for at most 9,000 seconds, a prefix or a DNS server for a day. A hop limit under 64, or an MTU outside 1,280 to the link's own, is ignored. The time for which a neighbor's answer holds is 10 to 60 seconds, and the time between two solicitations 1 to 2. Only a router in the table can set these two, and they go back to 30 and 1 when that router is gone.
    - **No RA can shorten an address's time to under two hours** (RFC 4862, section 5.5.3). An address can still lose its place in a full table, as the next two items say.
    - **A full table keeps what answers and gives up what doesn't.** A new router that finds no place is turned away, and every router that hasn't answered for 10 seconds is asked at once. A prefix may lose its place, and with it the node's address, when its routers are gone, or when nobody has announced it for 30 minutes.
    - **Which prefix goes.** Anyone can say in a router's name that it stops, and then make up six prefixes. So what was there before an attack must outlast what the attack brought. First goes a prefix whose routers are gone and whose address isn't in use, then one whose routers are gone and never answered, then one whose router has yet to answer. Of two alike, the newer goes. A prefix whose router did answer goes only if none of those is there. If one prefix alone has lost its routers and its address is in use, it stays, and the new prefix is turned away.
    - **What is on the link.** An announced prefix counts while a router that announced it is there, or while the node has an address in it. A router that isn't a default router may announce one too (RFC 4861, section 4.2). That counts for 30 minutes after it was last announced, and only for a prefix of 64 bits or more: a forged "everything is on the link" must not outlast its sender.
    - **A datagram goes** to its destination, if that is on the link. Otherwise it goes to the fixed gateway if that answers, then to a router that has answered, then to one not tried yet. When a router fails, the next one takes over at once, with the datagrams that waited.
    - **The source address** follows RFC 6724's rules 1, 2, 3, 5.5 and 8. An address from DHCPv6 comes after the others before rule 8 looks at shared bits. There is none while a fixed address is in use (rule 3). A client may name its own.
15. **The interface is `aspis.net.udp/1`,** number `0x021a` ([0070](0070-the-object-id-format.md), rule 5). It is `local`, so no other node can reach it.
    - Datagrams lie in 64 slots of 2,048 octets that the server shares with its client, 32 for each direction. A call hands slots over, at most 16 at a time. No index lies in shared memory.
    - The latest `open` of a flow has it, so a client that was started again can't be locked out by its last run.
    - **No method waits for the network.** An eventcount advances when a datagram came, a slot came free or the node's addresses changed. But a call can make the server write frames, and then it may wait for the driver (rule 18). `send` says at once whether each datagram was taken, or why not: there is no route, for example.
    - It stays unpublished until C29 has used it.
16. **Settings** are configuration and never authority: `address`, `gateway` and `peer-1` to `peer-64`. Each is a variable of a server's environment, and `grammars/net-settings.abnf` gives its form. An operator can set one with a kernel argument, such as `root.ip-server.address=[2001:db8::7]/64`. One that can't be read is logged, and the node goes on without it.
17. **ASPIS isn't a complete IPv6 node as RFC 8504 describes one.** These are the known departures. Each can be closed alone.

    | What the standards ask | What ASPIS does | Why |
    |---|---|---|
    | Reassemble fragments (RFC 8200; RFC 8504, section 5.1: must) | Drops them | State that a stranger can fill. QUIC never fragments |
    | Process every extension header (RFC 8504, section 5.2: must). Section 5.3 allows limits, which should be configurable | Walks two kinds, with fixed limits. Drops the rest | QUIC needs none |
    | Send ICMPv6 errors (RFC 4443; RFC 8504, section 5.8: must) | Sends none, and passes none on | They reflect traffic and answer scans. A client gets its result from `send` |
    | Path MTU discovery (RFC 8201: should) | Ignores Packet Too Big | Anyone can forge one. QUIC probes by itself |
    | Redirects (RFC 8504, section 5.4: should) | Ignored | A forged one moves traffic |
    | Router preferences and specific routes (RFC 4191; RFC 8504, section 5.9: must), and load sharing (RFC 4311: should) | Ignored | One card and few routers. Rule 14 picks one that answers |
    | MLD version 1 when a router asks in it (RFC 9777, section 8.2.1: must) | Answers with a version 2 report | A second state machine for a protocol of 1999. A switch that knows only version 1 may miss our groups |
    | DHCPv6: a longest wait of up to a day, if a server names it (RFC 9915, sections 21.24 and 21.25: must) | At most an hour, which is the default | A forged one would silence a node for a day |
    | DHCPv6: 10 tries for a Request (RFC 9915, section 7.6) | 4 | A server that doesn't answer in 15 seconds rarely does, and a liar costs less |
    | DHCPv6: the server's own times (RFC 9915, sections 21.4 and 21.6: must), and no renewal if T1 is "forever" (section 7.7) | Rule 3's ranges. They are mostly shorter than granted, but T1 is at least 30 seconds, so a shorter one is lengthened | Lies, "forever" and chatter |
    | DHCPv6: the offer with the highest preference (RFC 9915, section 18.2.9: should), and 255 at once (section 18.2.1) | A server that failed lately comes after one that didn't (rule 3) | A liar, or a server whose addresses are always taken, would win each time |
    | DHCPv6: use only the addresses for which the server gave no error (RFC 9915, section 18.2.10.1) | After "no binding", the address stays in use until its lease ends, while the node asks for it again | Connections go on. DAD has shown that nobody else has it |
    | DHCPv6: keep an address that a renewal doesn't name (RFC 9915, section 18.2.10.1) | It gives way if the same answer has another | One place for a leased address |
    | DHCPv6: Confirm after the link comes back (RFC 9915, section 18.2.12: should) | A new search | RFC 7844, section 4.2 says not to confirm |
    | DHCPv6: a renewal or a Confirm when the network's prefixes change (RFC 9915, section 18.2.12: should) | A new search under a new name, once the old network's routers fail to answer (rule 4). Otherwise nothing | Either message would name the old address to the new network. Otherwise the lease's own times do it |
    | DHCPv6: a name made once from a real card and a real time, kept in stable storage, which an administrator can replace (RFC 9915, section 11.2: must) | A made-up one for each network, computed from the secret, with no command to replace it. Until C25, a new one at each boot | RFC 7844, section 4.3 allows made-up values. Rule 4 asks for one for each network |
    | DHCPv6: Information-request ends with the first answer (RFC 9915, section 15) | An answer with no name server doesn't end it | It is the only thing that the node asks for |
    | DHCPv6: stop using what a Reply no longer has (RFC 9915, section 18.2.10.5: should) | Only if the server that gave the name servers says so. Another server's empty answer changes nothing, for at most 7 days | Two servers need not know the same |
    | DHCPv6: a limit on messages that can be set (RFC 9915, section 14.1) | Fixed | Nobody needs the setting |
    | DHCPv6: a new name each time that a node joins a network (RFC 7844, section 4.3: should) | The same one on the same network | Rule 4 |
    | DHCPv6: options in a random order (RFC 7844, sections 4.1 and 4.6: should) | By number | A simpler writer, and recordings that can be compared |
    | Temporary addresses (RFC 8981; RFC 8504, section 6.4: should, with a switch) | None | A server must be found |
    | A stub resolver for DNS (RFC 8504, section 7: should) | None | Rule 8 |
    | A flow label on what we send (RFC 6437: recommended) | Always 0 | Not needed yet |
    | A policy table for choosing addresses (RFC 6724, section 2.1), with known local prefixes (RFC 10076) | Only the five rules in rule 14. The rule that RFC 10076 makes a must, 5.5, is one of them | One card and few addresses. The locator orders destinations |
    | Store who sent a solicitation (RFC 4861, section 7.2.3: should) | Not stored | Rule 13. It costs one more exchange |
    | Take a neighbor's or a router's new card from a message that nobody asked for (RFC 4861, sections 6.3.4 and 7.2.5) | Asks at the old card first | A forged message mustn't move traffic. A real move costs seconds |
    | Answer every solicitation, and take a router's values as announced (RFC 4861) | Rules 2 and 14 limit both | Floods and forged values |
    | Take an on-link prefix of any length from any router, until its lifetime ends (RFC 4861, section 6.3.4) | Only as rule 14 says: under 64 bits it needs a default router that is there | A forged one would draw all traffic to neighbors that don't exist |
    | Wait up to the time that a multicast query names (RFC 9777, section 6.2) | At most 10 seconds, which is its usual value | A forged query can name 2.3 hours. Switches would forget the node's groups |
    | A random part in the reachable time (RFC 4861, section 6.3.4) | None | Few nodes, and simpler tests |
    | DAD with the link's retransmission time, and 3 more probes after a loop (RFC 4862; RFC 7527, section 4.1) | Always 1 second, and none | The nonce already tells a loop from a claim |
    | Stop after a limited number of collisions (RFC 7217, section 6: must) | 3 tries, then again after 10 minutes, for as long as the link is up | A node with nobody at its console must come back by itself |

    RFC 9673 and RFC 9762 change nothing here: the first asks a host to process the hop-by-hop options header, which rule 2 does within its limits, and the second applies only to nodes that ask for prefixes with DHCPv6.

18. **The server trusts neither its driver nor its clients.** The driver is another process, and its device may have taken it over.
    - **What the driver says is checked:** each slot must be the driver's to give and named once, and each length and count must fit. At the first thing that is wrong, or a call that fails, the server drops the session and unmaps the driver's memory. It tries again after 100 milliseconds, and waits twice as long each time, up to 5 seconds. A driver that behaved for 10 seconds starts at the first wait again.
    - **A call to the driver has 1 second,** whatever a client's own deadline is. All the calls that one client's request needs have that second together. The server has one thread, so a client can also wait behind the calls that the server makes for itself. Each of those has a second of its own, so a driver that answers each of them just in time can hold a client up for several seconds.
    - **The driver's memory goes when the driver ends,** and a touch then ends the server. So the server touches it only after a call that the driver answered, and at most 4 frames each time. That makes the gap short and doesn't close it.
    - **No frame waits for a slot.** One that has none, or that the driver doesn't take, is lost and counted, as on any network.
    - **The server asks how the link is every 2 seconds.** A link that went down and came back in between counts as down and then up, since it may lead to another network now. Every address is checked again. Frames that came before the change was seen aren't looked at.
    - **A flood from one side doesn't keep the other waiting.** After each message, after each timer, and after 40 advances of the driver's eventcount with neither, there is one round of the wire: at most 32 frames come in. A client that takes nothing loses only its own datagrams.
    - **The network counts as usable** when the link is up and an address is in use that isn't link-local. If three searches found no router, the link-local one will do.

## Consequences

- **ASPIS owns the bugs of its packet code,** some of which `smoltcp` has surely fixed. The answer is its size, three fuzz targets, an independent oracle and the seeded model. Nothing in `aspis.net.udp/1` says what lies below it, so the choice can be undone. The POSIX network stack (C43) may still bring `smoltcp` for TCP. The six findings above apply there too.
- **Two crates in the fuzz workspace are under 0BSD,** `smoltcp` and `managed`, which it needs. [0008](0008-mpl-2.0-license.md), rule 4 allows that license, as the project owner decided on 2026-12-22. They only run in tests and never ship: `cargo xtask fuzz build` refuses a product lock file that names either.
- **Someone on the same link can still deny service.** They can object to every address, or pose as the router. The node logs it. The attacker gains no access that way, since a peer's certificate decides who it is.
- **Someone on the link can still end an address in use,** when the table holds six and at least two have lost their routers. They say in the routers' names that those stop. Then a new prefix pushes the newest of these addresses out, and connections from it break. If fewer than six were there, the attacker must fill the rest from a router of their own that answers, or the made-up prefixes go first. The other choice, to keep every address in use, would let anyone fill the table once and lock a new network's prefix out. An address from a router that isn't a default router is weaker, since such a router is never asked.
- **A made-up prefix of 64 bits can hide the real network of that name.** The node takes an address in it, and looks for that network's nodes on the link, for up to a day. That is how SLAAC works, and it harms only traffic to the networks that the attacker named, at most 8 of them.
- **After an attack stops, the node recovers.** Say that forged routers filled the table, and fell silent. The node is reachable through an honest router within 60 seconds of that router's next RA, or within 90 seconds if the forged ones had answered. A new peer on the link can call the node again 60 seconds after the attack, whatever filled the table of neighbors. The model holds these bounds on a link that loses nothing. They don't hold after someone objected to the node's addresses, which rest for 10 minutes, or spoke in the honest router's name, whose forged prefixes can hold places for 30 minutes, or posed as a DHCPv6 server, as below.
- **A driver that ends at the wrong moment takes the IP server with it.** The gap of rule 18 is a few copies long. The server's restart (rule 9) then brings the network back. Until C73's policy restarts servers, somebody has to do it.
- **A driver that hangs or is slow holds the server's clients up,** for a second or for a few (rule 18). One that hangs counts as gone after its first second. Each new try, at most every 5 seconds then, costs up to a second again. A client that can't wait that long needs a thread of its own for these calls.
- **A router that dies in use is noticed after up to about 38 seconds:** 30 while its last answer holds, 5 of delay, and 3 tries. A peer on the link is noticed as fast, and a router can make that at most 71 seconds. Connections to other networks lose their datagrams until then. That is longer than an idle timeout of 30 seconds, which is common for QUIC. C29 has to choose its timeouts with this in mind, or tell the stack that a peer is silent, for which there is no call yet.
- **On a network that uses only DHCPv6,** a node gets an address by itself. The server picks it and keeps a record of the node, so whether it stays the same is up to that server. When the server moves the node to another address, connections from the old one end.
- **Some managed networks still need a fixed address:** those that let only handed-out addresses through, and still tell nodes to make their own. The node can't notice that.
- **Anyone on the link can pose as the DHCPv6 server,** and no client has a usable way to check one. **A liar who stays and answers can hold a node on a network with only DHCPv6 for as long as it stays.** Once it is gone, every server is asked within 24 hours. One that says that the address is wrong, or gives another, ends it then. Otherwise it ends after 7 days. Plugging the link in again ends it at once. So does the end of the only router that showed the network, if another one is there (rule 4). The harm is an address that doesn't work, never access. A fixed address keeps a node out of this.
- **Such a liar can also hide one peer.** It grants that peer's address, which may belong to a certificate authority or a name server in any network. **If the node has no other address than the leased one and the link-local one,** it can't reach that peer, for as long as the lease lasts. It could reach nobody else either, so this adds little. If it has a self-made one too, the first datagram to that peer ends the lease (rule 3). **Until the node itself sends one, it drops what that peer sends,** as if it came from its own address. Nothing ends the lease for that, because anyone in any network can write that source on a datagram.
- **An honest server can lose a lease that way.** Say that a server gives a node the old address of a peer, and the node's client still tries that peer there. If the node has a self-made address too, it gives the leased one up until the link goes down.
- **A move to another network is noticed late.** A router is asked about once a minute, so the lease can be renewed once more in that time, or until a router of the new network answers. If somebody forges the old router's goodbye just before the move, nothing notices it, and the lease ends in its own time. **The other price:** where routers announce no prefix, the loss of the router that gave the name looks like a move, even if a second one carries on. The node then asks for a new address, and connections from the old one end.
- **A node with two routers can be held by such a liar too.** It keeps to a router that answers, even if it has no address of that router's network, and that router may drop what comes from another's. Rule 5.5 picks an address for a router, and nothing picks a router for an address. The seeded model found this. It isn't settled.
- **A DHCPv6 server that comes back after hours of silence may be asked only after 66 minutes.** That is the longest wait, an hour, and a tenth.
- **Until C25 stores the secret, each reboot looks like a new node to a DHCPv6 server.** The old address stays taken until its lease ends, and a small pool could run out.
- **Accepted records change with this one.** [0070](0070-the-object-id-format.md), rule 5 has the number `0x021a`. Three more change when the server is built, since they speak of it: [0004](0004-network-transparency-and-failure.md), rule 1 says that traversal comes later, [0073](0073-the-root-server-and-the-boot-manifest.md) names the IP server among M4's entries, and [0082](0082-supervision-of-system-servers.md), rule 2 gives its class. The network server needs a class of its own, from C29.
- **Still open:** the server's threads and its share of a core; whether a node with one core can run all of M4; the port and the timeouts (C29); storing the secret (C25); the registry's list (C36); whether the POSIX network stack uses this server (C43); and address translators (D170).

## References

- [RFC 8200, IPv6](https://www.rfc-editor.org/info/rfc8200), with its update [RFC 9673, hop-by-hop options](https://www.rfc-editor.org/info/rfc9673)
- [RFC 8504, IPv6 node requirements](https://www.rfc-editor.org/info/rfc8504)
- [RFC 4861, neighbor discovery](https://www.rfc-editor.org/info/rfc4861), with its updates [RFC 7559](https://www.rfc-editor.org/info/rfc7559) and [RFC 9762](https://www.rfc-editor.org/info/rfc9762)
- [RFC 4862, stateless address autoconfiguration](https://www.rfc-editor.org/info/rfc4862), [RFC 7527, enhanced duplicate address detection](https://www.rfc-editor.org/info/rfc7527) and [RFC 7217, opaque interface identifiers](https://www.rfc-editor.org/info/rfc7217)
- [RFC 6724, address selection](https://www.rfc-editor.org/info/rfc6724), with its update [RFC 10076](https://www.rfc-editor.org/info/rfc10076)
- [RFC 9777, MLD version 2](https://www.rfc-editor.org/info/rfc9777), which replaces RFC 3810
- [RFC 4443, ICMPv6](https://www.rfc-editor.org/info/rfc4443) and [RFC 8106, DNS options in router advertisements](https://www.rfc-editor.org/info/rfc8106)
- [RFC 9915, DHCPv6](https://www.rfc-editor.org/info/rfc9915), which replaces RFC 8415, and [RFC 3646, its options for DNS](https://www.rfc-editor.org/info/rfc3646)
- [RFC 7844, anonymity profiles for DHCP clients](https://www.rfc-editor.org/info/rfc7844), and [RFC 7824, privacy considerations for DHCPv6](https://www.rfc-editor.org/info/rfc7824)
- [RFC 8981, temporary addresses](https://www.rfc-editor.org/info/rfc8981), not built
- [RFC 9000, QUIC](https://www.rfc-editor.org/info/rfc9000)
- [`smoltcp`](https://github.com/smoltcp-rs/smoltcp), and [the fix for its prefix length panic, closed without a merge](https://github.com/smoltcp-rs/smoltcp/pull/1265)
