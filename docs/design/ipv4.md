<!-- SPDX-FileCopyrightText: 2026 Nicole Roy -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# IPv4 beside IPv6

*2026-12-24, updated 2026-12-31. How ASPIS gets IPv4 beside the IPv6 that it was designed and built for. It led to rule 19 of [0089](../decisions/0089-node-networking.md), and to chunk C89 of the [build plan](build-plan.md#m6-a-console-you-can-log-in-to). Nothing here is built.*

The project owner's words, of 2026-12-24: "ASPIS will need to also support IPv4." That is settled. This note is about how, and in which order. It means IPv4 for everything that uses the network: calls between nodes, the time from public servers, and people's programs. It isn't only the outside of the [tunnel](reaching-the-realm.md).

**Terms.** ARP is the Address Resolution Protocol, by which IPv4 nodes on one link find each other's cards. DHCPv4 is the Dynamic Host Configuration Protocol for IPv4, by which a server hands out addresses. ICMP is the Internet Control Message Protocol. NAT is network address translation, and NAT64 is NAT from IPv6 to IPv4. MTU is the maximum transmission unit. The **mapped form** of an IPv4 address is an IPv6 address that holds it, `::ffff:192.0.2.7` (RFC 4291, section 2.5.5.2).

1. [What is IPv6 alone today](#1-what-is-ipv6-alone-today)
2. [One address type](#2-one-address-type)
3. [One server, two families](#3-one-server-two-families)
4. [Getting an address](#4-getting-an-address)
5. [Calls between nodes](#5-calls-between-nodes)
6. [Networks with NAT64](#6-networks-with-nat64)
7. [The time, and people's programs](#7-the-time-and-peoples-programs)
8. [What the first version leaves out](#8-what-the-first-version-leaves-out)
9. [What a liar on the link gains](#9-what-a-liar-on-the-link-gains)
10. [The order, and the size](#10-the-order-and-the-size)
11. [For the work under way: what not to nail shut](#11-for-the-work-under-way-what-not-to-nail-shut)
12. [Tests](#12-tests)
13. [What was considered and not chosen](#13-what-was-considered-and-not-chosen)
14. [Open questions](#14-open-questions)

## 1. What is IPv6 alone today

- **`crates/net` and the IP server.** Every address in them is an IPv6 address. A frame of another kind is dropped.
- **The settings.** `address`, `gateway`, `dns` and `peer-N` take an IPv6 address in brackets.
- **The time client.** It asks name servers for IPv6 addresses alone, and refuses a time server that is named by an IPv4 address.
- **The locator and the engine** of the network server. quinn-proto itself takes both families. One small function of ours drops IPv4.
- **The tests:** the link peer, the oracle's features and the seeded model.

What isn't IPv6 alone: the network driver's interface passes whole Ethernet frames and never looks at their kind. Certificates name nodes, and never addresses of either family ([0083](../decisions/0083-the-certificate-profile-and-its-library.md)). And no published interface carries an IP address, so every one of them can still change.

## 2. One address type

**An address stays 16 octets in every interface, record and message, and an IPv4 address is written in its mapped form.** So `aspis.net.udp`, `aspis.ca`, `aspis.identity` and `aspis.rpc.peers` keep their layout. Only their comments change, and the checks behind them.

**In code it is `core::net::IpAddr`.** One pair of functions turns the 16 octets into it and back, at the edge of a program. Then the compiler names each place that has to decide about IPv4. Where only IPv6 makes sense, as in neighbor discovery, the type stays `Ipv6Addr`.

**In settings and logs people read `192.0.2.7`,** without brackets. `address` and `gateway` take one value of each family, with a comma between them: `address=[2001:db8::7]/64,192.0.2.7/24`.

**On the wire the mapped form stays forbidden.** An IPv6 packet from or to such an address is dropped, today and always. Otherwise somebody could send an IPv6 packet that looks like one from an IPv4 neighbor. The two rules look like opposites, so they stand side by side in the code and in 0089, rule 19.

## 3. One server, two families

IPv4 goes into the same IP server and the same `crates/net`. What was hard in the IPv6 part carries over as it is:

- who gets into the table of neighbors: only those that we send to;
- the table's places, the shares of strangers, and the limits on questions and answers;
- an address in use is defended once, and given up at the second claim;
- a router counts only when it has answered;
- the flows, the slots, and all that has to do with the driver and the clients.

What is new:

- **The IPv4 header** and its checksum. Every packet that we send says "don't fragment". Such a packet needs no number of its own (RFC 6864). QUIC asks for the same (RFC 9000, section 14).
- **ARP** (RFC 826), with the checks of RFC 5227. RFC 826 lets any ARP message change a neighbor's card. ASPIS asks at the old card first, as it does for IPv6. A request is answered without storing who asked.
- **Echo replies,** and no other ICMP message. For IPv6 the project owner decided on 2026-12-31 that a node sends the few error messages that the standard requires, at a low rate, and none to scans of its ports ([0089](../decisions/0089-node-networking.md), rule 2). IPv4 gets the same later ([D184](design-backlog.md#decided-on-2026-12-31-and-not-built)).
- **DHCPv4,** which is the largest piece.
- **A second pseudo-header** for the checksums of UDP and TCP. TCP is there for the time client's flow alone, as with IPv6 ([0089](../decisions/0089-node-networking.md), rules 1 and 2): Network Time Security begins with a TCP connection to port 4460. A UDP datagram without a checksum is legal in IPv4 (RFC 768) and is taken. What ASPIS carries over UDP checks itself.

**What is dropped, and counted:** fragments, a header with options, a packet from `0.0.0.0/8`, `127.0.0.0/8`, `224.0.0.0/4` or `240.0.0.0/4`, one from an address of ours, and one to a broadcast or a group, but for an answer of DHCPv4.

**Sizes.** QUIC's 1,200 octets are a packet of 1,228. The ceiling stays 1,452 octets of payload for both families. IPv4 could carry 1,472 on Ethernet. But 1,452 over IPv4 becomes exactly 1,500 behind a NAT64, and one number is simpler. A link that can't carry 1,280 is still refused.

## 4. Getting an address

- **A fixed address,** if the settings have one. Then no server is asked.
- **Otherwise DHCPv4,** always, also when the node has IPv6. The families don't wait for each other.
- **No link-local IPv4 address** (`169.254.0.0/16`). The IPv6 one does that job, and every node has it.

**The client is a DHCPv4 client's smallest part:** Discover, Request, renewing, rebinding and Decline. It sends no host name. It doesn't ask for an address that it had elsewhere (RFC 7844, sections 3.3 and 3.7). It names itself by its card's address and nothing else (section 3.5). A server's times are held to the ranges that 0089, rule 3 has for DHCPv6.

**It checks an address before use:** three ARP questions, 1 to 2 seconds apart, and 2 seconds more (RFC 5227). With the random wait at the start that is 4 to 7 seconds, against 1 to 2 for IPv6.

**What 0089 promises for IPv6 can't all be kept.** An IPv6 address of ours looks random and differs from network to network (rule 4), as the project owner decided. A DHCPv4 server picks the address itself, and reads the card's own address in every request. So a network's operators can know the machine again. They can today, too, since that address is in each frame, but here it is also written into the server's list. The only remedy is another card address for each network. The project owner decided on 2026-12-31 that it is built before laptops move between networks (0089, rule 4). How is open in [D185](design-backlog.md#decided-on-2026-12-31-and-not-built).

## 5. Calls between nodes

Calls go over IPv4 as soon as the IP server and the locator know it. They need no tunnel, if the nodes reach each other.

- **The order of tries** is in [the tunnel's note](reaching-the-realm.md#6-which-way-a-call-goes). IPv6 comes before IPv4, as RFC 10076 has it. The next address is tried a second after the last try began, whatever came back, and not after 6 seconds of silence. A network whose IPv6 is broken beside IPv4 that works is common, and today it would use up most of the 10 seconds that a first call may take.
- **Many nodes can share one IPv4 address,** behind one router. The network server lets one address begin one handshake at a time ([0093](../decisions/0093-the-secure-rpc-transport.md), rule 8). So for IPv4 it counts the address together with the port. The totals stay, and strangers still have one place together.
- **An address that a translator made up is worthless later.** 0093, rule 10 said that a node can be dialed where it came from. Behind a translator that holds while the connection stands. So the locator keeps such an address only if the node lists it itself.
- **So a node behind a translator is a stranger each time that it dials directly.** It comes from its router's address, and the node that it calls doesn't know that one. All strangers share one place for a handshake, and one hostile machine on the internet can keep it busy for as long as it likes. Then every laptop that dials a home node's open port is shut out on that way. This is the price of counting by address, and it is accepted here. **The tunnel is the remedy:** handshakes through it have places of their own (0093, rule 8). Between C89 and C90 there is no remedy. Another would be a token that a node gives its peer after a good handshake, and that opens a known place from any address. It isn't planned.
- **A private address can be somebody else's.** `192.168.1.10` in the registry's list may be another machine where the caller is now. It has no certificate of the realm, so the try fails and nothing else happens. But that machine learns that somebody looks for an ASPIS node. If the subnet is the same as at home, the node can't tell the difference, and the try costs a second before the tunnel's turn.
- **It can also be the caller's own.** Then it is left out of the list, and the lease stays ([section 9](#9-what-a-liar-on-the-link-gains)).

## 6. Networks with NAT64

Some networks have IPv6 alone, and a translator for the IPv4 world. A node there has no IPv4 address, and still wants to reach a hub or a peer that has nothing else.

- **The IP server does it, and its clients notice nothing.** A client sends to a mapped address. The server puts the IPv4 address behind the network's prefix (RFC 6052), and sends IPv6. An answer goes the same way back.
- **The prefix** comes from the router's announcements (RFC 8781). RFC 9872 recommends this way. If none was announced, the well-known `64:ff9b::/96` is tried.
- **Only when the node has no IPv4 address.**
- **Only an answer is turned back.** The server gives a client an IPv4 address in the mapped form only if that client's flow sent to this address. Everything else from behind the prefix stays an ordinary IPv6 packet, with its IPv6 address. Otherwise somebody could send from `64:ff9b::7f00:1` and reach a client as `127.0.0.1`, or as a neighbor with a private address. That is what [section 2](#2-one-address-type) forbids on the wire. It also means that a prefix which covers a real IPv6 peer changes nothing for that peer. The server remembers the last few such addresses of each flow. How many is C89's.
- **The address inside passes every check of an IPv4 packet,** and must be a global one, when it goes out and when it comes back. RFC 6052, section 3.1 demands that for the well-known prefix. ASPIS does it with every prefix, so a private IPv4 address behind a network's own prefix can't be reached.
- **A prefix that covers an address or an on-link prefix of the node, its router or a name server is refused.** Anybody on the link can announce one.
- **DHCPv4's option 108,** by which a network says that it would rather give no IPv4 address (RFC 8925), may be asked for only once this works.
- A program that insists on an IPv4 address of its own needs more, a translator on the node (464XLAT). That isn't planned.

## 7. The time, and people's programs

- **The time from public servers** works only over IPv6 today ([0088](../decisions/0088-time-on-a-node-and-between-nodes.md), rule 11). Many homes have IPv4 alone. There the founding node gets no date without a person, so this is IPv4's first real use on one node. The client asks for both kinds of address, and takes servers named by an IPv4 address. Servers with a private address are refused, as the IPv6 rule already has it.
- **POSIX programs** get `AF_INET` beside `AF_INET6` from the network stack server (C43). [0012](../decisions/0012-posix-compatibility-layer.md) says so now. An `AF_INET6` socket that takes IPv4 callers in the mapped form is ordinary POSIX behavior, and the switch `IPV6_V6ONLY` turns it off. **What a program expects beyond that, and C43 owes:**
  - **`127.0.0.1`,** and all of `127.0.0.0/8`, inside the network stack server, as `::1`. It never reaches the IP server or the wire, and a packet from the wire with such an address is dropped (section 3).
  - **Names that lead to IPv4 addresses.** Programs ask for both kinds, and `localhost` is answered on the node. ASPIS has no resolver for programs yet, for either family (0089, rule 8), so C43 needs one.
  - **Broadcast and multicast: not in the first version.** Sending to such an address, or joining a group, is an error that the program sees, and not silence. So programs that look for devices on the local network don't work at first.
- **Browsers at the edge** of a realm (C52) come over IPv4 too. [D117](design-backlog.md#m7-workloads-and-discovery) asks how.

## 8. What the first version leaves out

| Left out | Why that is right for now |
|---|---|
| Putting fragments together. RFC 1122, section 3.3.2 asks for it | State that strangers can fill. The same departure as for IPv6 (0089, rule 17) |
| ICMP errors, redirects, "fragmentation needed" | They can be forged. QUIC measures the path itself. The node is to send a few itself, later (D184) |
| Options in the header | Nobody needs them, and many routers drop them |
| Multicast, and so IGMP, and broadcast but for DHCPv4 and ARP | None of ASPIS's own servers needs them. People's programs get an error ([section 7](#7-the-time-and-peoples-programs)) |
| Routes from DHCPv4 (option 121) | A client that doesn't ask for them ignores them (RFC 3442). A few networks with unusual routes need a fixed gateway |
| Option 114, the address of a captive portal | There is no browser to open it with |

## 9. What a liar on the link gains

DHCPv4 has no protection that anybody uses. One lie gives a node its address, its router and its name servers together, and so all its IPv4 traffic that leaves the link. Of each such lie:

- **No access.** A peer's certificate decides who it is.
- **Watching and stopping.** The liar sees which addresses the node talks to, and can drop packets. Whoever owns the router can do that anyway.
- **IPv6 stays as it was.** Nothing that DHCPv4 says changes an IPv6 address or route.
- **The tunnel's inside stays as it was.** The IP server never sees an inner address, so no route and no subnet can pull inner packets out ([the tunnel's note, section 14](reaching-the-realm.md#14-where-it-sits-on-a-node)).
- **A lease can hide a peer** by giving the node that peer's address. For IPv6 the node gives such a lease up as soon as it sends to the peer (0089, rule 3). **For IPv4 that holds for public addresses alone.** Two private networks often use the same address by chance: a hotel may well give the laptop `192.168.1.10`, which is the founding node's at home. If the laptop then gave its lease up, it would have no IPv4 address until the link goes down, and perhaps no tunnel. So it keeps the lease and leaves that one address of the peer out. A liar who does this on purpose hides one private address, and the tunnel is still there.

## 10. The order, and the size

1. **Now, in words and limits only:** section 11. It costs little before the interfaces are published, and a new version of each afterwards.
2. **IPv4 in the IP server:** header, ARP, conflict check, echo, a fixed address, DHCPv4, one router. **This is all that the tunnel's outside needs.**
3. **Calls between nodes over IPv4.**
4. **The time client,** with TCP segments for its flow.
5. **NAT64,** and then option 108.
6. **`AF_INET`,** with C43.

Steps 2 to 5 are C89. **It is built right after the first login,** in M6's second stage, and before C43 and the second node. A login needs no network. The project owner decided so on 2026-12-24 ([0102](../decisions/0102-a-tunnel-to-the-realm.md), Context).

**The size is an estimate.** In `smoltcp` 0.14.0, what only IPv4 needs is about 3,000 lines, multicast among them. In `crates/net` it may be 1,200 to 1,800, about half of that DHCPv4, and more than as much again in tests.

## 11. For the work under way: what not to nail shut

Running tracks finish as they are. They leave these doors open, before anything is published:

- **No text says that ASPIS never speaks IPv4.** An address is "an IPv6 address, or an IPv4 address in its mapped form".
- **Room for more addresses:** 12 in the `state` of `aspis.net.udp`, where it is 9; 8 for a node in `aspis.ca`, `aspis.identity` and the locator, where it is 4. A node on a network with two IPv6 prefixes can have two addresses there, a private IPv4 address, and the public one that a person entered for a forwarded port. That is 4 already, and a fixed IPv6 address makes 5. Its inner addresses are computed and not listed, but the locator holds up to two of them as well.
- **`aspis.net.udp` isn't published before IPv4 has used it.**
- **The check for "an address that a node can have" is in one place.** It is in `crates/net`, and copied in `crates/node-identity` and the fuzz harness. Whoever touches a copy makes it the one function.
- **No new code takes an address for a node's name,** counts nodes by address, or assumes that every node can be dialed.
- **A stored record with addresses** gets the larger limit before the first real node writes one.
- **C36's request has room for a tunnel key** ([the tunnel's note, section 17](reaching-the-realm.md#17-what-must-be-decided-when)).
- **The socket interface of C43** starts with both families.
- **What people see** of a node's addresses has room for more than one line.

## 12. Tests

- **`net-frame`, `net-stack` and `net-settings`** get IPv4, with `smoltcp`'s IPv4 features as the oracle. DHCPv4 gets a target like `net-dhcp`, with a second reader.
- **The seeded model** gets hosts that speak IPv4, a DHCPv4 server that lies, translators, and a lease whose address a peer also lists: a private one stays, and a public one goes.
- **The link peer** gets ARP, DHCPv4 and their lies, and a router with NAT64. Its lies there: packets from behind the prefix with loopback, private and group addresses inside, one from a global address that nobody sent to, and a prefix that covers the node's own network or a real IPv6 peer.
- **QEMU's own network** offers IPv4 and should have a DHCPv4 server, which nobody in this project wrote. DHCPv6 never had that. It wasn't tried yet.
- **A translator between two nodes,** which forgets after 30 seconds and changes ports, for C40 and C90.

## 13. What was considered and not chosen

| Option | Why not |
|---|---|
| **An address as a union of two kinds,** in the interfaces | Clearer to read. It changes the layout of four interfaces and every record, for a difference that one function can hold |
| **`Ipv6Addr` everywhere in code, with mapped addresses** | The compiler would no longer say which places forgot about IPv4 |
| **A second server for IPv4** | Two owners of one card, and all limits twice |
| **`smoltcp` for IPv4** | It would bring its queue and its second of silence between questions, findings 1 and 4 in 0089's Context, and the rules for neighbors would be there twice |
| **IPv4 only as the tunnel's outside** | The project owner asked for more, and most of the work is the same |
| **DHCPv4 only where IPv6 gives no address** | It would tell a network less. But peers and time servers with IPv4 alone would be out of reach on a network that has both |

## 14. Open questions

- **How a node knows, before it has sent a frame, which made-up card address a network gets** (D185).
- **Which of ICMP's error messages a node sends over IPv4.** That it sends the few that the standard requires, later, is decided (D184).
- **How large a subnet a server may name.** 0089, rule 19 takes 8 to 32 bits. Clouds that give a single address, `/32`, with a router outside it, are to be tried with C81.
- **Which name servers get the three places** when both families offer some. For now those of DHCPv4 come after those of DHCPv6, and the last place stays a router's.
- **How long the wait before the next address is, and how many tries run at once.** A second and four are guesses. A handshake takes seconds in QEMU, and nobody has measured one on hardware.
- **Whether a peer behind a translator gets a token** that opens a known place ([section 5](#5-calls-between-nodes)), or the tunnel is enough.
- **Whether the IP server's share and memory suffice.** ARP is a broadcast, so every machine's questions on a link now reach the server.
- **Whether a node lists its private IPv4 addresses in the registry.** For now yes: they are what helps at one site.
