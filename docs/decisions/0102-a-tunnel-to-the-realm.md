<!-- SPDX-FileCopyrightText: 2026 Nicole Roy -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# 0102. A tunnel to the realm

- **Status:** Proposed
- **Date:** 2026-12-24

## Context

The project owner set a new tenet on 2026-12-24: "internode connections should be able to happen via a wireguard vpn to the rest of the realm. This is important for realms behind NAT/firewalls and for mobile nodes like laptops." NAT is network address translation, by which many machines share one public address and nobody outside can call them. A VPN is a virtual private network. WireGuard® is such a VPN's protocol, and the software for it. ("WireGuard" is a registered trademark of Jason A. Donenfeld.)

[0004](0004-network-transparency-and-failure.md), rule 1 always assumed that nodes behind translators take part, and no record said how. Calls between nodes go over QUIC ([0093](0093-the-secure-rpc-transport.md), proposed). QUIC alone doesn't do it: a hidden node can be called only while a connection of its own stands, only the end that dialed can move to another network, and two hidden nodes never meet.

WireGuard's handshake rests on X25519 alone. [0003](0003-hybrid-post-quantum-cryptography.md) asks for a hybrid with ML-KEM-768 everywhere. So this record also has to say what may rest on the tunnel. The [design note](../design/reaching-the-realm.md) has the cases, the analysis, the sources and the options that weren't chosen.

**Terms.** The **outer** packet is what the network sees, and the **inner** packet is what the tunnel carries. A **hub** is a machine that every node can reach, and that passes inner packets on.

Claude drafted this record. **The project owner decided that there is a tunnel, that it is WireGuard, and that ASPIS supports IPv4.** Four more choices are the project owner's and aren't made yet. The rules are written with the answers that Claude recommends, each marked "Recommended, question N":

1. Which machine may be the hub, and what it may learn (rule 4).
2. Whether calls take the tunnel only when there is no direct way, or always (rule 5). Trying directly first shows the local network, such as a hotel's, which addresses a node looks for.
3. When IPv4 is built, against the first login ([0089](0089-node-networking.md), rule 19).
4. Whether the first version may fail on networks that let only web traffic through (rule 10).

Everything else is Claude's default. **Nothing is built.**

## Decision

1. **The tunnel is a way for packets, and never a reason to trust one.**
   - Every call goes over QUIC with the hybrid key exchange, composite certificates at both ends and the tree's verdict, inside the tunnel as outside it. The two calls on which only the server shows a certificate stay as they are ([0020](0020-realm-certificate-authority.md), rule 3).
   - A tunnel key names a node to the tunnel and to nobody else. No manager, policy or log takes "came through the tunnel" or an inner address as a proof.
   - **Whoever breaks X25519, has a node's tunnel key or runs the hub** can see which nodes talk, when and how much. They can disturb, delay and stop packets. They can't read a call, make one, or pass for a node.
2. **It is WireGuard's protocol, version 1, unchanged,** so that any machine that speaks it can be the hub.
   - Only what protects itself may go through: UDP to and from port 51515, between nodes of the realm.
   - **WireGuard's pre-shared key** may be set by a person at an ordinary hub, from the first version on. The node makes it and shows it once for the hub's configuration, and never tries without it afterwards. WireGuard's author now suggests using that key. It hides who talks to whom from somebody who breaks X25519 later, and keeps them out of the inner network. It doesn't stop the forged message of the Consequences.
   - At a hub that is a node it stays empty in the first version. The step after it takes it from the QUIC connection between the two.
   - WireGuard's author has begun to look into a version 2. The kind and version are stored beside each key, and nothing above the tunnel server knows them. If version 2 is out before C90 begins, this rule is looked at again.
3. **A server of its own carries it,** the tunnel server, between the IP server and the network server.
   - Below, it has one flow of `aspis.net.udp/1`, over IPv4 or IPv6. Above, it serves the same interface to the network server alone, with IPv6 inside. The transport doesn't change.
   - It holds its own key and its sessions' keys. So it is never debugged. Its restart class is restart, and it isn't critical.
   - It is ASPIS's own code, without a heap or unsafe code, over `aspis-crypto`. Its library is `crates/tunnel`. The name WireGuard isn't in the name of any program, crate or interface.
4. **Each node keeps a tunnel open to a hub.** *Recommended, question 1:* the hub is a node of the realm, or an ordinary machine with WireGuard.
   - **A hub that is a node takes its list from the registry, stores the last one that it checked, and starts with it.** It drops a node's tunnel when it hears that the node was revoked or removed, and never because its copy of the tree is old or missing. Otherwise a hidden founding node could be locked out by a hub that waits for its word. Rule 1 makes that safe. A setting at the hub names the founding node's tunnel key as the first entry.
   - It passes on only inner packets of rule 2 whose source is the sender's own address and whose destination is another node on the list.
   - An ordinary hub is trusted to deliver, and with who talks to whom and when. A person keeps its list, and removes a lost node there by hand. Until then that node can send packets into the inner network, and make no call.
   - A realm has at most two hubs, which know nothing of each other. A node has a tunnel to each. A hub named in a node's settings has one of the two places, and the registry's fill the rest.
   - **A node closes its tunnel to a hub that the tree or the registry calls removed,** and uses that key never again. A new key makes a new hub. A hub can hold that news back from nodes that reach the realm through it alone, until their copy of the tree is too old and they close their connections ([0093](0093-the-secure-rpc-transport.md), rule 4). A second hub is the remedy.
   - **A node sends only to the addresses that the settings or the registry give for the hub.** A packet from anywhere else, however authentic, never changes that. Otherwise a hotel's operator could stay in the middle after the laptop has left.
   - Without a hub, nodes that reach each other directly go on as before. The others are `unreachable`.
   - A node sends something at least every 25 seconds, so that its router keeps the way open.
5. **A direct way comes first, and the tunnel second.** *Recommended, question 2.* The locator has the inner addresses as one more source ([0089](0089-node-networking.md), rule 5).
   - They have a fixed place: after the direct address that proved itself last, those on a common link and public ones, and before private addresses of other networks and those that failed lately. **An inner address never counts as the one that proved itself last.** So one call through the tunnel doesn't make it the first way for good.
   - **The next address is tried a second after the last try began, whatever came back,** and at most three direct tries come before the tunnel. So nobody can keep a call from the tunnel by answering a little.
   - When a node's own addresses change, its marks of failure on direct addresses go.
6. **Inner addresses are computed, not handed out.** Each is an IPv6 address with a private prefix (RFC 4193) from the hash of the realm's name, the hub's number, and 64 bits from the hash of the node's UUID. So an authority leads to an address. It proves nothing. The registry refuses a second node with the same one.
   - **It makes no node known.** Handshakes that come through the tunnel have places of their own at the network server, and never take those of direct ones ([0093](0093-the-secure-rpc-transport.md), rule 8, proposed).
   - A packet with an inner source counts only if the tunnel server brings it, from the hub whose number it has, and one with another source only if the IP server does.
7. **A node's tunnel key** is an X25519 pair that the tunnel server makes after the entropy gate, as a long-lived key ([0021](0021-entropy-before-keys.md), rule 5). It is kept on the encrypted volume, and is related to no other key.
   - The node gives the public half to the CA with its request ([0095](0095-admission-enrollment-and-the-rpc-ca.md), rule 2, proposed), under the signature of the new operational key. The registry keeps it beside the node's addresses, can replace it, and shows both only to nodes of the realm. It isn't in the authorization tree.
   - **The registry refuses a tunnel key that any other node, hub or invitation has or had.** A hub knows its peers by these keys alone, so a node that registered another's could cut that one off. A hub never moves a key from one node to another by itself.
   - A new identity brings a new tunnel key. After a restore of the machine, every session is dropped before anything is sent.
   - **The number in the handshake that must always grow is a count,** of the machine's starts and then the seconds since the start, and never the date. A node may have no date yet, and may need the tunnel to ask for one. After 90 seconds in which a hub says nothing, every second message has a number that is ahead, by 1, 2, 4 and so on up to 2^40 starts. Only a number that the hub answered is stored, for each hub by itself. So an old disk catches up in minutes, and a hub that is down moves nothing.
8. **A node that can reach the founding node only through the hub joins with an invitation.** An administrator makes it for one node: the hub, and a one-time tunnel key. It admits nobody: the node still needs the approval of its fingerprint. It is never in an image. C76 says how it is handed over.
   - **At a hub that is a node** it opens the way to port 51515 of the CA's node and nothing else, and ends when the node has joined, or with the approval after 7 days.
   - **An ordinary hub keeps neither limit by itself.** The realm writes a packet filter for the person together with the entry, and the lines that take both away, and the registry reminds the administrator. Until a person deletes the key, it works.
   - **A node that is already in the realm gets one too,** if its tunnel key doesn't work any more and it has no other way: after the forged message, or with an old disk. Over the way that it opens, the node registers a new key.
9. **Packets aren't fragmented for the tunnel.** QUIC's smallest datagram needs a path that carries 1,308 octets over IPv4 and 1,328 over IPv6. On a smaller one the node says so, and the tunnel can't be used.
10. **Some networks stay closed.** *Recommended, question 4:* on a network that lets no UDP out, or wants a login on a web page first, the tunnel fails, and the node says so. A relay over TCP port 443 is [D176](../design/design-backlog.md#m9-federation-and-extension), and so is a direct way between two hidden nodes.
11. **Tests** are in the design note, section 15. Two of them decide: the tunnel works with WireGuard software that others wrote, through more than one change of session keys. And a hub that has every tunnel key gets no call through and can read none.

## Consequences

- **A laptop goes on when it changes networks,** if its calls go through the tunnel and it has a new address within 30 seconds. A connection that was direct is lost, as today.
- **Every packet through the tunnel is encrypted twice,** and goes through one more process, and twice through the hub's line. What that costs hasn't been measured. A node with one processor core has probably no room for it. Whether an ASPIS node is fast enough as a hub is open until C91 has measured it.
- **The hub is one place where a realm's traffic can be watched or stopped.** That is the price of reaching hidden nodes at all. Direct calls don't pay it. Theirs is another: each new try shows the local network the other node's addresses.
- **One forged message can shut a node out of a hub:** whoever has one of the two private keys, or breaks X25519, sends the greatest number there is. Only a new tunnel key helps, which a hidden node registers through an invitation. If it is the founding node, a person sets its new key at the hub.
- **ASPIS owns the bugs of one more protocol.** Faults that others had in 2026 were in the timers and the state, not in the cryptography.
- **Accepted records change with this one:** [0003](0003-hybrid-post-quantum-cryptography.md), rules 1 to 6 and its Consequences; [0004](0004-network-transparency-and-failure.md), rule 1; [0012](0012-posix-compatibility-layer.md), rule 1, for IPv4; [0020](0020-realm-certificate-authority.md), Context and rules 2 and 3; [0021](0021-entropy-before-keys.md), rule 5; [0069](0069-cryptography-libraries.md), rule 2; and [0070](0070-the-object-id-format.md), rule 5, one description. Proposed ones too: [0086](0086-key-records-and-the-key-service.md), rule 1; [0088](0088-time-on-a-node-and-between-nodes.md), rule 11; [0089](0089-node-networking.md); [0093](0093-the-secure-rpc-transport.md), rules 5, 8, 9 and 10; and [0095](0095-admission-enrollment-and-the-rpc-ca.md), rules 1, 2 and 4.
- **When the program comes,** [0073](0073-the-root-server-and-the-boot-manifest.md), [0082](0082-supervision-of-system-servers.md), rule 2 and [0098](0098-encrypted-copies-of-crashed-servers.md) (proposed) get its row, and 0070 a number if it needs an interface of its own.
- **D170 is answered if this record is accepted.** Before the first public release the project owner asks WireGuard's owner by email about the use of the name in our documents.
- **Still open:** what the design note lists in [section 18](../design/reaching-the-realm.md#18-open-questions), first of all a hub whose address changes.

## References

- [WireGuard: the protocol](https://www.wireguard.com/protocol/), [its paper](https://www.wireguard.com/papers/wireguard.pdf), [known limitations](https://www.wireguard.com/known-limitations/) and [the trademark policy](https://www.wireguard.com/trademark-policy/)
- [Jason A. Donenfeld on post-quantum keys and a version 2](https://lists.zx2c4.com/pipermail/wireguard/2026-December/009817.html), 2026-12-02
- [Lipp, Blanchet and Bhargavan, "A Mechanised Cryptographic Proof of the WireGuard Virtual Private Network Protocol"](https://hal.science/hal-02396640), 2019
- [RFC 9000, QUIC](https://www.rfc-editor.org/info/rfc9000), section 9 on connection migration
- [RFC 4193, unique local IPv6 addresses](https://www.rfc-editor.org/info/rfc4193), and [RFC 4787, how translators treat UDP](https://www.rfc-editor.org/info/rfc4787)
